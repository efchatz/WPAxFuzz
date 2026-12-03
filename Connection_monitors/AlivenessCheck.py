from ipaddress import IPv4Address, IPv4Network
import json
import logging
from pathlib import Path

import settings
import threading
from time import sleep
from Msgs_colors import bcolors
from network_discovery import active_arp_addresses
import subprocess


logger = logging.getLogger(__name__)


def _ping_ipv4(address, wait):
    # Validate the address before handing it to the executable as an argument.
    target = str(IPv4Address(address))
    return subprocess.call(
        ["ping", "-n", "-c", "1", "-W", wait, target],
        stdout=subprocess.DEVNULL,
    )


def _probe_ipv4(address):
    target = str(IPv4Address(address))
    return subprocess.call(
        ["ping", "-n", "-c", "1", "-W", "0.1", target],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )


class AllvCheck(threading.Thread):

    def __init__(self, targeted_STA, mode):
        super(AllvCheck, self).__init__()
        self.targeted_STA = targeted_STA
        self.mode = mode
             
    def run(self):
        try:
            target_ip = json.loads(Path('src/config.json').read_text(encoding='utf-8')).get('STA_info', {}).get('TARGETED_STA_IP_ADDRESS', '')
            target_ip = str(IPv4Address(target_ip)) if target_ip else None
            network = None if target_ip else self.find_LAN_prefix()
        except (OSError, ValueError, KeyError, TypeError, RuntimeError) as error:
            print(f'Cannot determine the target network: {error}')
            settings.IP_not_alive = True
            settings.retrieving_IP = True
            return
        targeted_sta_IP = self.find_IP_of_STA(network, target_ip)
        if targeted_sta_IP is None:
            settings.IP_not_alive = True
            settings.retrieving_IP = True
            return
        if self.mode == 'fuzzing':
            while True:
                sleep(1)
                ping_Response = self.pingg(targeted_sta_IP)
                if ping_Response == 'found':
                    pass
                elif ping_Response == 'notfound':
                    settings.is_alive = False
                    print(f'\n{bcolors.FAIL}STA is unresponsive{bcolors.ENDC}\n')
                    while True:
                        input(bcolors.WARNING + 'Reconnect the STA and press Enter to resume:\n' + bcolors.ENDC)
                        if self.pingg(targeted_sta_IP) == 'found':
                            print(f'{bcolors.OKCYAN}Pausing for 20s and proceeding to the next subtype of frames{bcolors.ENDC}\n')
                            sleep(20)
                            settings.is_alive = True
                            settings.conn_loss = False
                            break
        elif self.mode == 'attacking':
            while True:
                sleep(1)
                ping_Response = self.pingg(targeted_sta_IP)
                if ping_Response == 'found':
                    pass
                elif ping_Response == 'notfound':
                    settings.is_alive = False
                    
            
            
 
    def pingg(self, sta_Ip):
        try:
            status = _ping_ipv4(sta_Ip, "1")
        except (OSError, ValueError):
            logger.exception("Could not run the station ping")
            return '1'
        return 'found' if status == 0 else 'notfound'

    def find_LAN_prefix(self):
        """Use the routed IPv4 interface rather than the first hostname address."""
        try:
            route = json.loads(subprocess.check_output(
                ['ip', '-j', '-4', 'route', 'get', '1.1.1.1'], text=True
            ))[0]
            interface, source = route['dev'], route['prefsrc'] if 'prefsrc' in route else route['src']
            addresses = json.loads(subprocess.check_output(
                ['ip', '-j', '-4', 'addr', 'show', 'dev', interface], text=True
            ))[0]['addr_info']
            address = next(item for item in addresses if item.get('local') == source)
            network = IPv4Network(f"{source}/{address['prefixlen']}", strict=False)
        except (OSError, subprocess.CalledProcessError, ValueError, KeyError, IndexError, StopIteration, TypeError) as error:
            raise RuntimeError('cannot determine the routed IPv4 subnet; set the target IPv4 in setup') from error
        self.lan_interface = interface
        print(f'Using {interface} on {network} for station IP discovery')
        return network
        
    def _lookup_arp_ipv4(self):
        try:
            entries = subprocess.check_output(
                ["arp", "-a"], encoding="utf-8", errors="replace"
            )
        except (OSError, subprocess.CalledProcessError):
            print('arp -a exception.')
            return None

        target = self.targeted_STA.casefold()
        for entry in entries.splitlines():
            fields = entry.split()
            # Match the MAC column and validate the address before it reaches ping.
            if len(fields) < 4 or fields[2] != "at" or fields[3].casefold() != target:
                continue
            address = fields[1]
            if not (address.startswith("(") and address.endswith(")")):
                continue
            try:
                return str(IPv4Address(address[1:-1]))
            except ValueError:
                continue
        return None

    def find_IP_of_STA(self, network, target_ip=None):
        if target_ip:
            print(f'Using configured target IPv4: {target_ip}')
            return self._verify_target(str(IPv4Address(target_ip)))
        sta_ip = self._lookup_arp_ipv4()
        if sta_ip:
            return self._verify_target(sta_ip)
        if network.num_addresses > 256:
            print(f'{network} is too large to probe automatically. Set target IPv4 in setup.')
            return None
        try:
            peers = active_arp_addresses(getattr(self, 'lan_interface', None), network)
        except RuntimeError as error:
            print(f'Active ARP discovery unavailable: {error}. Trying the neighbor cache sweep.')
        else:
            sta_ip = peers.get(self.targeted_STA.lower())
            if sta_ip:
                print(f'Active ARP found target IP: {sta_ip}')
                return self._verify_target(sta_ip)
            print(f'No ARP response from target {self.targeted_STA} on {network}.')
            return None
        print(f'Probing {network} to populate ARP for target {self.targeted_STA}...')
        for address in network.hosts():
            try:
                _probe_ipv4(str(address))
            except (OSError, ValueError):
                logger.exception('Could not run the address discovery ping')
                break
            sta_ip = self._lookup_arp_ipv4()
            if sta_ip:
                print(f'Retrieved target IP: {sta_ip}')
                return self._verify_target(sta_ip)
        print(f'No ARP entry for target {self.targeted_STA}. Confirm its IP or network path in setup.')
        return None

    def _verify_target(self, address):
        if self.pingg(address) != 'found':
            print(f'Target IPv4 {address} does not answer ICMP echo. The aliveness monitor cannot classify disconnects; no fuzzing started.')
            return None
        print(f'Target {address} answered ICMP echo.')
        settings.retrieving_IP = True
        return address
