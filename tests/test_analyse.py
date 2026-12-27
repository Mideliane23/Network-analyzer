from analyze import finn_arp_spoofing, finn_portskanning


#TESTER FOR PORTSCANNING (SYN)

def lag_syn(antall, mellomrom):
    return [
        {"syn": True, "src": "A", "dst": "B", "tid": i * mellomrom, "dport": i + 1}
        for i in range(antall)
    ]


def test_rask_skanning_oppdages():
    assert ("A", "B") in finn_portskanning(lag_syn(20, mellomrom=1))


def test_under_grensen_gir_ingen_treff():
    assert finn_portskanning(lag_syn(19, mellomrom=1)) == {}


def test_treg_skanning_gir_ingen_treff():
    assert finn_portskanning(lag_syn(20, mellomrom=100)) == {}


#TESTER FOR ARP SCAN

def lag_arp(ip, mac):
    return {"nettverk": "ARP", "src": ip, "mac": mac}


def test_ip_med_to_mac_oppdages():
    rader = [lag_arp("10.0.0.1", "aa"), lag_arp("10.0.0.1", "bb")]
    assert finn_arp_spoofing(rader) == {"10.0.0.1": {"aa", "bb"}}


def test_normal_arp_gir_ingen_treff():
    rader = [lag_arp("10.0.0.1", "aa"), lag_arp("10.0.0.1", "aa"), lag_arp("10.0.0.2", "bb")]
    assert finn_arp_spoofing(rader) == {}


def test_arp_probe_ignoreres():
    rader = [lag_arp("0.0.0.0", "aa"), lag_arp("0.0.0.0", "bb")]
    assert finn_arp_spoofing(rader) == {}