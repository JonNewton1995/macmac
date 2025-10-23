# MACMAC_WINDOWS.py
# Run as Administrator (required for netsh and Bluetooth)
# pip install bleak requests

import subprocess
import re
import requests
import asyncio
from bleak import BleakScanner
import time

# Free OUI API
OUI_API_URL = "https://api.macvendors.com/"

# Store devices
devices = {}

def is_local_admin(mac):
    """Check if MAC is locally administered (bit 2 of first octet set)"""
    try:
        first = int(mac[:2], 16)
        return (first & 0x02) == 0x02
    except:
        return False

def lookup_oui(mac):
    """Lookup vendor from OUI"""
    try:
        resp = requests.get(OUI_API_URL + mac[:8], timeout=5)
        return resp.text.strip() if resp.status_code == 200 else "Unknown"
    except:
        return "Lookup Failed"

def scan_wifi_connected():
    """Use netsh to get connected WiFi devices (Windows native)"""
    print("Scanning connected WiFi devices via netsh...")
    try:
        result = subprocess.check_output(
            ["netsh", "wlan", "show", "interfaces"], 
            text=True, 
            encoding='utf-8', 
            errors='ignore'
        )
        # Look for BSSID (AP MAC)
        bssids = re.findall(r"BSSID\s+:\s+([0-9A-Fa-f:]{17})", result)
        for bssid in bssids:
            mac = bssid.upper()
            if mac not in devices:
                vendor = lookup_oui(mac)
                is_false = is_local_admin(mac)
                devices[mac] = {'vendor': vendor, 'is_false': is_false, 'source': 'WiFi-AP'}
                print(f"WiFi AP: {mac} | Vendor: {vendor} | False: {is_false}")
    except Exception as e:
        print(f"netsh failed: {e}")

    # Get devices from ARP table (connected clients)
    print("Scanning ARP table for connected devices...")
    try:
        arp = subprocess.check_output(["arp", "-a"], text=True)
        macs = re.findall(r"([0-9A-Fa-f]{2}-[0-9A-Fa-f]{2}-[0-9A-Fa-f]{2}-[0-9A-Fa-f]{2}-[0-9A-Fa-f]{2}-[0-9A-Fa-f]{2})", arp)
        for mac in macs:
            mac = mac.upper().replace("-", ":")
            if mac not in devices:
                vendor = lookup_oui(mac)
                is_false = is_local_admin(mac)
                devices[mac] = {'vendor': vendor, 'is_false': is_false, 'source': 'ARP'}
                print(f"ARP Device: {mac} | Vendor: {vendor} | False: {is_false}")
    except Exception as e:
        print(f"ARP scan failed: {e}")

async def scan_bluetooth():
    """Scan Bluetooth (works on Windows 11)"""
    print("Scanning Bluetooth devices...")
    try:
        bt_devices = await BleakScanner.discover(timeout=12.0)
        for d in bt_devices:
            mac = d.address.upper()
            if mac not in devices:
                vendor = lookup_oui(mac)
                is_false = is_local_admin(mac)
                devices[mac] = {'vendor': vendor, 'is_false': is_false, 'source': 'Bluetooth'}
                print(f"BT Device: {mac} | Vendor: {vendor} | False: {is_false}")
    except Exception as e:
        print(f"Bluetooth scan failed: {e}. Ensure Bluetooth is on and run as admin.")

def main():
    print("=== MAC HUNTER v2 - Windows 11 Edition ===\n")
    
    # 1. WiFi (connected only)
    scan_wifi_connected()
    
    # 2. Bluetooth
    asyncio.run(scan_bluetooth())
    
    # 3. Summary
    time.sleep(1)
    print("\n" + "="*60)
    print("SUMMARY")
    print("="*60)
    total = len(devices)
    false_count = sum(1 for info in devices.values() if info['is_false'])
    print(f"Total Unique MACs: {total}")
    print(f"Potential False/Spoofed MACs: {false_count} ({false_count/total*100:.1f}% if total else 0)")
    
    print("\nDETAILED REPORT:")
    for mac, info in sorted(devices.items()):
        status = "SPOOFED" if info['is_false'] else "LEGIT"
        print(f"  [{status}] {mac} → {info['vendor']} ({info['source']})")

    print("\nTip: Run periodically. High % of spoofed = heavy privacy mode or rogue devices.")

if __name__ == "__main__":
    main()