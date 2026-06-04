#!/usr/bin/env python3
"""
IP Security Analyzer
ローカルGeoIP + AbuseIPDB API + 逆DNS統合ツール
サーバーダウン時も最小限の機能で動作可能
"""

import re
import json
import socket
import requests
import sqlite3
from collections import Counter
from datetime import datetime, timedelta
from pathlib import Path
from typing import List, Dict, Optional
import argparse

class IPSecurityAnalyzer:
    def __init__(self, api_key: str = None, db_path: str = "ip_cache.db"):
        """
        初期化
        
        Args:
            api_key: AbuseIPDB API キー
            db_path: キャッシュDB パス
        """
        self.api_key = api_key
        self.db_path = db_path
        self._init_cache_db()
        self.geoip = self._load_geoip()
    
    def _init_cache_db(self):
        """キャッシュDB初期化"""
        conn = sqlite3.connect(self.db_path)
        c = conn.cursor()
        c.execute('''CREATE TABLE IF NOT EXISTS ip_cache
                    (ip TEXT PRIMARY KEY, 
                     data TEXT, 
                     timestamp DATETIME,
                     abuse_score INTEGER,
                     country TEXT,
                     city TEXT,
                     latitude REAL,
                     longitude REAL)''')
        conn.commit()
        conn.close()
    
    def _load_geoip(self):
        """MaxMind GeoIP2 ローダー"""
        try:
            import geoip2.database
            # ローカル GeoLite2-City.mmdb を想定
            # ない場合は None を返す
            db_files = [
                'GeoLite2-City.mmdb',
                './GeoLite2-City.mmdb',
                '/usr/share/GeoIP/GeoLite2-City.mmdb'
            ]
            for db_file in db_files:
                if Path(db_file).exists():
                    return geoip2.database.Reader(db_file)
            return None
        except ImportError:
            print("[WARNING] geoip2 モジュールがインストールされていません")
            print("          pip install geoip2")
            return None
    
    def _get_geoip_data(self, ip: str) -> Dict:
        """ローカル GeoIP データ取得"""
        if not self.geoip:
            return {}
        
        try:
            response = self.geoip.city(ip)
            return {
                'country': response.country.iso_code,
                'city': response.city.name or 'Unknown',
                'latitude': response.location.latitude,
                'longitude': response.location.longitude,
                'timezone': response.location.time_zone
            }
        except Exception as e:
            return {'error': str(e)}
    
    def _get_reverse_dns(self, ip: str) -> str:
        """逆DNS参照（ローカル実行）"""
        try:
            hostname, _, _ = socket.gethostbyaddr(ip)
            return hostname
        except (socket.herror, socket.timeout):
            return 'Unknown'
    
    def _get_abuseipdb_data(self, ip: str, max_age_days: int = 90) -> Dict:
        """AbuseIPDB API から評判データ取得（キャッシュ付き）"""
        
        # キャッシュ確認
        cached = self._get_cached(ip)
        if cached:
            return cached
        
        # API が利用できない場合
        if not self.api_key:
            return {'abuse_score': 0, 'total_reports': 0, 'isp': 'API_KEY_NOT_SET'}
        
        try:
            headers = {
                'Key': self.api_key,
                'Accept': 'application/json'
            }
            params = {
                'ipAddress': ip,
                'maxAgeInDays': max_age_days
            }
            
            response = requests.get(
                'https://api.abuseipdb.com/api/v2/check',
                headers=headers,
                params=params,
                timeout=5
            )
            
            if response.status_code == 200:
                data = response.json()['data']
                result = {
                    'abuse_score': data.get('abuseConfidenceScore', 0),
                    'total_reports': data.get('totalReports', 0),
                    'isp': data.get('isp', 'Unknown'),
                    'last_reported': data.get('lastReportedAt', 'Never')
                }
                # キャッシュに保存
                self._cache_result(ip, result)
                return result
            else:
                return {'error': f'API Error: {response.status_code}'}
        
        except requests.exceptions.Timeout:
            print(f"[WARNING] AbuseIPDB API timeout for {ip}")
            return {'error': 'API_TIMEOUT'}
        except Exception as e:
            print(f"[WARNING] AbuseIPDB API error: {e}")
            return {'error': str(e)}
    
    def _cache_result(self, ip: str, data: Dict):
        """結果をキャッシュに保存"""
        conn = sqlite3.connect(self.db_path)
        c = conn.cursor()
        c.execute('''INSERT OR REPLACE INTO ip_cache 
                    (ip, data, timestamp, abuse_score, country, city, latitude, longitude)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?)''',
                  (ip, json.dumps(data), datetime.now(),
                   data.get('abuse_score', 0),
                   data.get('country', 'Unknown'),
                   data.get('city', 'Unknown'),
                   data.get('latitude', 0),
                   data.get('longitude', 0)))
        conn.commit()
        conn.close()
    
    def _get_cached(self, ip: str, max_age_hours: int = 24) -> Optional[Dict]:
        """キャッシュから取得"""
        conn = sqlite3.connect(self.db_path)
        c = conn.cursor()
        c.execute('SELECT data, timestamp FROM ip_cache WHERE ip = ?', (ip,))
        result = c.fetchone()
        conn.close()
        
        if result:
            data, timestamp = result
            cached_time = datetime.fromisoformat(timestamp)
            if datetime.now() - cached_time < timedelta(hours=max_age_hours):
                return json.loads(data)
        
        return None
    
    def check_ip(self, ip: str) -> Dict:
        """単一 IP をワンコード チェック"""
        result = {
            'ip': ip,
            'timestamp': datetime.now().isoformat()
        }
        
        # GeoIP（ローカル）
        geo_data = self._get_geoip_data(ip)
        result.update(geo_data)
        
        # 逆DNS（ローカル）
        result['hostname'] = self._get_reverse_dns(ip)
        
        # AbuseIPDB（オンライン+キャッシュ）
        abuse_data = self._get_abuseipdb_data(ip)
        result.update(abuse_data)
        
        return result
    
    def check_ips_batch(self, ips: List[str], top_n: int = 10) -> List[Dict]:
        """複数 IP をバッチチェック＋ランキング"""
        ip_counts = Counter(ips)
        
        results = []
        for ip, count in ip_counts.most_common(top_n):
            check = self.check_ip(ip)
            check['request_count'] = count
            results.append(check)
        
        return results
    
    def extract_ips_from_log(self, logfile: str, pattern: str = None) -> List[str]:
        """ログファイルから IP 抽出"""
        ips = []
        
        # デフォルトパターン（Apache/Nginx）
        if not pattern:
            pattern = r'^(\d+\.\d+\.\d+\.\d+)'
        
        try:
            with open(logfile, 'r', encoding='utf-8', errors='ignore') as f:
                for line in f:
                    match = re.match(pattern, line)
                    if match:
                        ips.append(match.group(1))
        except FileNotFoundError:
            print(f"[ERROR] Log file not found: {logfile}")
        
        return ips
    
    def generate_report(self, results: List[Dict], format: str = 'table') -> str:
        """結果をレポート形式で出力"""
        if format == 'json':
            return json.dumps(results, indent=2, ensure_ascii=False)
        
        # テーブル形式
        report = []
        report.append("=" * 140)
        report.append(f"{'IP':<15} | {'Country':<5} | {'City':<15} | "
                     f"{'Abuse%':<7} | {'Reports':<8} | {'Requests':<8} | "
                     f"{'Lat':<9} | {'Lon':<9} | {'Hostname':<30}")
        report.append("=" * 140)
        
        for r in results:
            ip = r.get('ip', 'N/A')
            country = r.get('country', 'N/A')[:5]
            city = r.get('city', 'N/A')[:15]
            abuse = r.get('abuse_score', 0)
            reports = r.get('total_reports', 0)
            requests = r.get('request_count', 0)
            lat = f"{r.get('latitude', 0):.4f}" if r.get('latitude') else 'N/A'
            lon = f"{r.get('longitude', 0):.4f}" if r.get('longitude') else 'N/A'
            hostname = r.get('hostname', 'Unknown')[:30]
            
            # 危険度による色付け（ANSI）
            abuse_risk = "🔴" if abuse >= 75 else "🟡" if abuse >= 25 else "🟢"
            
            report.append(f"{ip:<15} | {country:<5} | {city:<15} | "
                         f"{abuse:>6}% {abuse_risk} | {reports:>7} | {requests:>7} | "
                         f"{lat:>8} | {lon:>8} | {hostname:<30}")
        
        report.append("=" * 140)
        return "\n".join(report)


def main():
    parser = argparse.ArgumentParser(
        description='IP Security Analyzer - GeoIP + AbuseIPDB統合ツール'
    )
    parser.add_argument('--api-key', help='AbuseIPDB API キー')
    parser.add_argument('--log-file', help='解析対象のログファイル')
    parser.add_argument('--ip', help='単一 IP をチェック')
    parser.add_argument('--top', type=int, default=10, help='表示する IP 数（デフォルト: 10）')
    parser.add_argument('--format', default='table', choices=['table', 'json'], help='出力形式')
    parser.add_argument('--db', default='ip_cache.db', help='キャッシュ DB パス')
    
    args = parser.parse_args()
    
    analyzer = IPSecurityAnalyzer(api_key=args.api_key, db_path=args.db)
    
    if args.ip:
        # 単一 IP チェック
        result = analyzer.check_ip(args.ip)
        print(json.dumps(result, indent=2, ensure_ascii=False, default=str))
    
    elif args.log_file:
        # ログファイルから IP 抽出・分析
        print(f"[*] Analyzing {args.log_file}...")
        ips = analyzer.extract_ips_from_log(args.log_file)
        print(f"[*] Found {len(ips)} IPs ({len(set(ips))} unique)")
        
        results = analyzer.check_ips_batch(ips, top_n=args.top)
        
        report = analyzer.generate_report(results, format=args.format)
        print(report)
    
    else:
        parser.print_help()


if __name__ == '__main__':
    main()
