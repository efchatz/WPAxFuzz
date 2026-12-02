from ipaddress import IPv4Address
import logging

import settings
import threading
from time import sleep
from Msgs_colors import bcolors
import subprocess
import os


logger = logging.getLogger(__name__)


def _ping_ipv4(address, wait):
    # Validate the address before handing it to the executable as an argument.
    target = str(IPv4Address(address))
    return subprocess.call(
        ["ping", "-f", "-c", "1", "-W", wait, target],
        stdout=subprocess.DEVNULL,
    )


class AllvCheck(threading.Thread):

    def __init__(self, targeted_STA, mode):
        super(AllvCheck, self).__init__()
        self.targeted_STA = targeted_STA
        self.mode = mode
             
    def run(self):
        ip_prefix = self.find_LAN_prefix()
        targeted_sta_IP = self.find_IP_of_STA(ip_prefix)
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
        while True:
            print("\n\n" + bcolors.OKGREEN + '----Retrieving your IP address----' + bcolors.ENDC)
            ip_prefix = subprocess.check_output(['hostname -I | cut -d "." -f 1,2,3 '], shell=True)
            ip_prefix = ip_prefix[:-1].decode("utf-8")
            if len(ip_prefix) > 5:
                print('\nFound IP prefix: '+ ip_prefix + ' ')
                return ip_prefix
            else:
                print('Could not retrieve your IP address! Retrying in 3s.')
                sleep(3)
        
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

    def find_IP_of_STA(self, ip_prefix):
        temp = ip_prefix
        print('\n\n' + bcolors.OKGREEN + '----Pinging all hosts with an IP prefix of: ' + ip_prefix + '.xx----' + bcolors.ENDC)
        found = False
        while not found:
            sleep(0.5)
            for i in range(1,254):
                ip_prefix += '.' + str(i)
                try:
                    _ping_ipv4(ip_prefix, "0.01")
                except (OSError, ValueError):
                    logger.exception("Could not run the address discovery ping")
                ip_prefix = temp	
                sta_Ip = self._lookup_arp_ipv4()
                if sta_Ip is not None:
                    print('\nRetrieved IP of MAC: ' + self.targeted_STA + '   is   ' + sta_Ip + '\n' )
                    found = 1
                    responsive = self.pingg(sta_Ip)
                    while responsive == 'notfound' or responsive == '1':
                        if responsive == '1': #look at pingg function, exception has been triggered
                            print('Sleeping 10s because something went really wrong. Check your WNIC')
                            sleep(10)
                        else:
                            print('\n' + bcolors.WARNING + 'Pinging stopped responding' + bcolors.ENDC)
                            input(bcolors.WARNING + 'Get the STA back online and press enter: ' + bcolors.ENDC)
                        responsive = self.pingg(sta_Ip)
                    print("\nSTA is responsive")
                    settings.retrieving_IP = True
                    return sta_Ip
                else: 
                    print('\n' + bcolors.FAIL + 'Could not find the IP of MAC: ' + bcolors.ENDC + self.targeted_STA)
                    settings.IP_not_alive = True
                    settings.retrieving_IP = True
                    os._exit(0)
