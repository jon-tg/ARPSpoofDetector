from scapy.all import sniff
IP_MAC_MAP = {}

def processPacket(packet):
	src_IP = packet['ARP'].psrc
	src_MAC = packet['Ether'].src
	if src_MAC in IP_MAC_MAP.keys():
		if IP_MAC_MAP[src_MAC] != src_IP:
			try:
				old_IP = IP_MAC_MAP[src_MAC]
			except:
				old_IP = "unknown"
				
			message = "\n POSSIBLE ARP ATTACK DETECTED \n" + "IT IS POSSIBLE THAT THE MACHINE WITH IP ADDRESS " + str(old_IP) + " IS PRETENDING TO BE " + str(src_IP) + "\n "
			return message
	else: 
		IP_MAC_MAP[src_MAC] = src_IP

sniff(count=0, filter="arp", store=0, prn=processPacket)
