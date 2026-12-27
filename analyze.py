#Will recive a PCAP file and analyze the traffic captured 
#It will not be in real time 

#Run the file with: python analyze.py trafikk.pcap

#from scapy.all import rdpcap
from scapy.all import ARP, ICMP, IP, TCP, UDP, IPv6, rdpcap
from collections import Counter
import argparse
from pathlib import Path



def pcap_fil(verdi):
    sti = Path(verdi)
    if sti.suffix.lower() not in {".pcap", ".pcapng"}:
        #Check that the file has a pcap or pcapng (used in wireshark) ending
        raise argparse.ArgumentTypeError("The file must have a .pcap ending")
    if not sti.is_file():
        #Check that the file exist
        raise argparse.ArgumentTypeError(f"Cannot find the {sti}")
    return sti



parser = argparse.ArgumentParser(description="Analyze a PCAP file")
parser.add_argument("filename", type=pcap_fil, help="PCAP file to read")
args = parser.parse_args()

try:
    packets = rdpcap(str(args.filename))
except (OSError, EOFError, Scapy_Exception) as feil:
    parser.error(f"Could not read {args.filename}: {feil}")

print(f"Read {len(packets)} packets")



def hent_info(pakke):
    info = {
        "tid": float(pakke.time), "lengde": len(pakke),
        "nettverk": "annet", "transport": None,
        "src": None, "dst": None, "sport": None, "dport": None,
    }

    # Lag 3 (og ARP)
    if IP in pakke:
        info.update(nettverk="IPv4", src=pakke[IP].src, dst=pakke[IP].dst)
    elif IPv6 in pakke:
        info.update(nettverk="IPv6", src=pakke[IPv6].src, dst=pakke[IPv6].dst)
    elif ARP in pakke:
        info.update(nettverk="ARP", src=pakke[ARP].psrc, dst=pakke[ARP].pdst)

    # Lag 4
    if TCP in pakke:
        info.update(transport="TCP", sport=pakke[TCP].sport, dport=pakke[TCP].dport)
    elif UDP in pakke:
        info.update(transport="UDP", sport=pakke[UDP].sport, dport=pakke[UDP].dport)
    elif ICMP in pakke:
        info["transport"] = "ICMP"

    return info


def oppsummer(rader):
    print("Nettverk: ", Counter(r["nettverk"] for r in rader))
    print("Transport:", Counter(r["transport"] for r in rader if r["transport"]))
    print("Avsendere:", Counter(r["src"] for r in rader if r["src"]).most_common(5))
    print("Porter:   ", Counter(r["dport"] for r in rader if r["dport"] is not None).most_common(5))


rader = [hent_info(p) for p in packets]
oppsummer(rader)

