from analyze import finn_portskanning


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

