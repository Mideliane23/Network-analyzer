#Will recive a PCAP file and analyze the traffic captured 
#It will not be in real time 

#Run the file with: python analyze.py trafikk.pcap

from scapy.all import rdpcap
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


