#Will recive a PCAP file and analyze the traffic captured 
#It will not be in real time 

#Run the file with: python analyze.py trafikk.pcap

#from scapy.all import rdpcap
from scapy.all import ARP, ICMP, IP, TCP, UDP, IPv6, rdpcap
from collections import Counter, defaultdict 
import argparse
from pathlib import Path


def pcap_fil(verdi):
    sti = Path(verdi)
    if sti.suffix.lower() not in {".pcap", ".pcapng"}:
        #Check that the file has a pcap or pcapng (used in wireshark) ending
        raise argparse.ArgumentTypeError("Filen må ha en pcap eller pcapng ending")
    if not sti.is_file():
        #Check that the file exist
        raise argparse.ArgumentTypeError(f"Kan ikke finne {sti}")
    return sti



def hent_info(pakke):
    info = {
        "tid": float(pakke.time), "lengde": len(pakke),
        "nettverk": "annet", "transport": None,
        "src": None, "dst": None, "sport": None, "dport": None,
        "syn": False,
        "mac": None,
    }

    # Lag 3 (og ARP)
    if IP in pakke:
        info.update(nettverk="IPv4", src=pakke[IP].src, dst=pakke[IP].dst)
    elif IPv6 in pakke:
        info.update(nettverk="IPv6", src=pakke[IPv6].src, dst=pakke[IPv6].dst)
    #elif ARP in pakke:
     #   info.update(nettverk="ARP", src=pakke[ARP].psrc, dst=pakke[ARP].pdst)
    elif ARP in pakke:
        info.update(nettverk="ARP", src=pakke[ARP].psrc, dst=pakke[ARP].pdst,
                    mac=pakke[ARP].hwsrc)
    
    # Lag 4
    if TCP in pakke:
        info.update(transport="TCP", sport=pakke[TCP].sport, dport=pakke[TCP].dport)
    elif UDP in pakke:
        info.update(transport="UDP", sport=pakke[UDP].sport, dport=pakke[UDP].dport)
    elif ICMP in pakke:
        info["transport"] = "ICMP"

    # Sjekk for SYN flagg (mulighet for SYN Flood angrep)
    if TCP in pakke:
        flagg = pakke[TCP].flags
        info["syn"] = bool(flagg.S and not flagg.A)
    return info


def oppsummer(rader):
    print("Nettverk: ", Counter(r["nettverk"] for r in rader))
    print("Transport:", Counter(r["transport"] for r in rader if r["transport"]))
    print("Avsendere:", Counter(r["src"] for r in rader if r["src"]).most_common(5))
    print("Porter:   ", Counter(r["dport"] for r in rader if r["dport"] is not None).most_common(5))




UKRYPTERTE_PORTER = {
    ("TCP", 21): "FTP",
    ("TCP", 23): "Telnet",
    ("TCP", 80): "HTTP",
    ("TCP", 110): "POP3",
    ("TCP", 143): "IMAP",
    ("UDP", 69): "TFTP",
    ("UDP", 161): "SNMP",
    ("TCP", 502): "Modbus",
}


def finn_ukryptert(rader):
    funn = Counter()
    for r in rader:
        til_tjener = UKRYPTERTE_PORTER.get((r["transport"], r["dport"]))
        fra_tjener = UKRYPTERTE_PORTER.get((r["transport"], r["sport"]))

        if til_tjener:
            funn[(til_tjener, r["src"], r["dst"], r["dport"])] += 1
        elif fra_tjener:
            funn[(fra_tjener, r["dst"], r["src"], r["sport"])] += 1
    return funn


def skriv_ukryptert(funn):
    print("\nMulig ukryptert trafikk:")
    if not funn:
        print("  Ingen treff på kjente porter")
    for (tjeneste, klient, tjener, port), antall in funn.most_common():
        print(f"  {tjeneste:<7} {klient} -> {tjener} port {port} ({antall} pakker)")


def finn_portskanning(rader, grense=20, vindu=60):
    """
    Her er det satt en grense på 20 pakker. Dette er ikke en standard eller absolutt - men for å unngå falske positive. Dette bør vurderes etter å ha
    sett opp mot normal trafikk. 
    Den vurderer også kun etter mange porter på et mål. 
    Den vurderer per dags dato kun SYN skanninger. UDP-skanning og TCP-varianter som FIN, NULL og Xmas er ikke inkludert.
    """
    # Samle (tid, port) for hvert par av kilde og mål
    forsok = defaultdict(list)
    for r in rader:
        if r["syn"]:
            forsok[(r["src"], r["dst"])].append((r["tid"], r["dport"]))

    funn = {}
    for par, hendelser in forsok.items():
        hendelser.sort()
        i_vindu = Counter()   # hvor mange ganger hver port finnes i vinduet
        start = 0             # eldste forsøk som fortsatt er med
        flest = set()

        for tid, port in hendelser:
            i_vindu[port] += 1

            # Fjern forsøk som er for gamle
            while tid - hendelser[start][0] > vindu:
                gammel_port = hendelser[start][1]
                i_vindu[gammel_port] -= 1
                if i_vindu[gammel_port] == 0:
                    del i_vindu[gammel_port]
                start += 1

            if len(i_vindu) > len(flest):
                flest = set(i_vindu)

        if len(flest) >= grense:
            funn[par] = flest

    return funn

def skriv_portskanning(funn):
    print("\nMulig portskanning:")
    if not funn:
        print("  Ingen treff")
    for (kilde, maal), porter in sorted(funn.items(), key=lambda x: len(x[1]), reverse=True):
        eksempler = ", ".join(str(p) for p in sorted(porter)[:5])
        print(f"  {kilde} -> {maal}: {len(porter)} porter (f.eks. {eksempler})")



def finn_arp_spoofing(rader):
    mac_per_ip = defaultdict(set)
    for r in rader:
        if r["nettverk"] == "ARP" and r["src"] != "0.0.0.0":
            mac_per_ip[r["src"]].add(r["mac"])

    return {ip: macer for ip, macer in mac_per_ip.items() if len(macer) > 1}


def skriv_arp_spoofing(funn):
    print("\nMulig ARP-spoofing:")
    if not funn:
        print("  Ingen treff")
    for ip, macer in funn.items():
        print(f"  {ip} er knyttet til {len(macer)} MAC-adresser: {', '.join(sorted(macer))}")



def main():
    print("-------------STARTER ANALYSE-------------")

    
    parser = argparse.ArgumentParser(description="Analyserer en pcap eller pcapng fil")
    parser.add_argument("filename", type=pcap_fil, help="Filen klar til lesing")
    args = parser.parse_args()

    try:
        packets = rdpcap(str(args.filename))
    except (OSError, EOFError, Scapy_Exception) as feil:
        parser.error(f"Kan ikke lese {args.filename}: {feil}")

    print(f"Leser {len(packets)} pakker")

    rader = [hent_info(p) for p in packets]
    oppsummer(rader)
    skriv_ukryptert(finn_ukryptert(rader))
    

    #Sjekker for rask og treg SYN SCAN 
    print("\n--- Rask skanning (60 sekunder) ---")
    skriv_portskanning(finn_portskanning(rader, grense=20, vindu=60))
    print("\n--- Treg skanning (1 time) ---")
    skriv_portskanning(finn_portskanning(rader, grense=50, vindu=3600))

    skriv_arp_spoofing(finn_arp_spoofing(rader))

    print("-------------ANALYSE FULLFØRT-------------")



if __name__ == "__main__":
    main()