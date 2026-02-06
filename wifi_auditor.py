import subprocess
import re
import os
from datetime import datetime


def get_mac_wifi_networks():
    """Get available Wi-Fi networks on Mac using airport command"""
    try:
        scan_result = subprocess.check_output([
            '/System/Library/PrivateFrameworks/Apple80211.framework/Versions/Current/Resources/airport',
            '-s'
        ], text=True)
        return scan_result
    except Exception as e:
        return f"Error scanning networks: {e}"


def get_saved_wifi_networks():
    """Get saved Wi-Fi networks using macOS networksetup command"""
    try:
        networks = subprocess.check_output([
            'networksetup',
            '-listpreferredwirelessnetworks',
            'en0'
        ], text=True)
        return networks
    except Exception as e:
        return f"Error getting saved networks: {e}"


def get_connection_history():
    """Get Wi-Fi connection history to identify trusted networks"""
    try:
        # Try to get system logs for Wi-Fi connections (last 30 days)
        history = subprocess.check_output([
            'log', 'show', '--predicate', 'subsystem contains "com.apple.wifi"',
            '--last', '30d', '--info'
        ], text=True)
        return history
    except:
        return ""


def analyze_network_security(network_name, connection_history=""):
    """Enhanced security analysis with connection history"""

    network_lower = network_name.lower()

    # High confidence classifications
    if any(keyword in network_lower for keyword in ['cmcc', 'chinanet', 'cu_', 'cu-']):
        return '🟡 CARRIER', 'Mobile carrier network'
    elif 'icourt' in network_lower:
        return '🟢 TRUSTED', 'Known workplace network'
    elif 'cup-' in network_lower or 'cup_wlan' in network_lower:
        return '🟢 TRUSTED', 'University network'
    elif any(device in network_name for device in ['iPhone', 'HONOR', 'HUAWEI', 'Redmi', 'OPPO', 'S22', 'Pura']):
        return '🟢 PERSONAL', 'Personal hotspot device'
    elif any(keyword in network_lower for keyword in ['marouane', 'kenza', 'yassine', 'haifa', '张雨', '李丹', '秋秋']):
        return '🟢 TRUSTED', 'Known personal network'
    elif any(router in network_lower for router in ['tp-link', 'tplink', 'dlink', 'netgear', 'asus']):
        return '🟡 ROUTER', 'Home router network'
    elif any(public in network_lower for public in ['daysinn', 'hotel', 'starbucks', 'airport', 'public']):
        return '🔴 PUBLIC', 'Public access network'
    elif any(suspicious in network_lower for suspicious in ['default', 'admin', 'linksys']):
        return '🟡 RISKY', 'Default router name'

    # Check connection history for unknown networks
    if connection_history and network_name in connection_history:
        return '🟢 KNOWN', 'Previously connected network'

    # Very short/weird names
    if len(network_name) <= 3 or network_name in ['.', '..', '...', '!', '?']:
        return '🟡 SUSPICIOUS', 'Unusual network name'

    return '⚪ UNKNOWN', 'Unclassified network'


def analyze_wifi_security():
    print("=== Advanced Wi-Fi Security Audit ===\n")

    print("🔍 Gathering network data...")
    connection_history = get_connection_history()

    print("1. Saved Network Security Analysis:")
    print("   (Intelligent classification based on name patterns and connection history)\n")

    saved_networks = get_saved_wifi_networks()

    # Parse and analyze all saved networks
    networks = []
    for line in saved_networks.split('\n'):
        if line.strip() and not line.startswith('Preferred'):
            network_name = line.strip().lstrip('•\t ')
            if network_name:
                security_level, reason = analyze_network_security(network_name, connection_history)
                networks.append((security_level, network_name, reason))

    # Display ALL networks with security analysis
    for i, (security_level, network_name, reason) in enumerate(networks, 1):
        print(f"   {security_level} {network_name}")
        print(f"      📝 {reason}")

    print(f"\n📊 Summary: Analyzed {len(networks)} saved networks")

    # Count security levels
    security_counts = {}
    for level, name, reason in networks:
        security_counts[level] = security_counts.get(level, 0) + 1

    print("\n2. Security Distribution:")
    for level, count in security_counts.items():
        print(f"   {level}: {count} networks")

    print("\n3. Security Legend:")
    print("   🟢 TRUSTED  - Known safe networks (work, university, personal)")
    print("   🟢 PERSONAL - Personal devices and hotspots")
    print("   🟢 KNOWN    - Previously connected networks")
    print("   🟡 CARRIER  - Mobile carrier networks")
    print("   🟡 ROUTER   - Home router networks")
    print("   🟡 SUSPICIOUS - Unusual or short network names")
    print("   🔴 PUBLIC   - Public access points (hotels, cafes)")
    print("   ⚪ UNKNOWN  - Unclassified networks")

    print("\n4. Security Recommendations:")
    trusted_count = security_counts.get('🟢 TRUSTED', 0) + security_counts.get('🟢 PERSONAL', 0) + security_counts.get(
        '🟢 KNOWN', 0)
    risky_count = security_counts.get('🔴 PUBLIC', 0) + security_counts.get('🟡 SUSPICIOUS', 0)

    print(f"   ✅ Keep {trusted_count} trusted networks")
    print(f"   🗑️  Consider removing {risky_count} risky/public networks")
    print("   🔒 Use VPN on all 🟡 and 🔴 classified networks")
    print("   📱 Regularly review and prune unused networks")


if __name__ == "__main__":
    analyze_wifi_security()