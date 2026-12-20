"""Server side, privacy and noise rules for flows (#85)."""
from backend.services.flow_roles import INTERNET, relation, service_name


def test_both_directions_give_one_relation():
    request = relation("192.168.1.10", "192.168.1.20", 6, 51515, 5432, False)
    answer = relation("192.168.1.20", "192.168.1.10", 6, 5432, 51515, False)
    assert request == answer == ("192.168.1.10", "192.168.1.20", 6, 5432)
    # Neither port is known: the lower one belongs to the server.
    assert relation("10.0.0.1", "10.0.0.2", 6, 7443, 52000, False) == ("10.0.0.2", "10.0.0.1", 6, 7443)


def test_outside_hosts_are_not_stored_unless_wanted():
    assert relation("10.0.0.5", "9.9.9.9", 17, 40000, 53, False) == ("10.0.0.5", INTERNET, 17, 53)
    assert relation("10.0.0.5", "9.9.9.9", 17, 40000, 53, True) == ("10.0.0.5", "9.9.9.9", 17, 53)
    assert relation("8.8.8.8", "9.9.9.9", 17, 40000, 53, False) is None


def test_noise_is_left_out_or_combined():
    assert relation("10.0.0.5", "224.0.0.251", 17, 5353, 5353, False) is None
    assert relation("10.0.0.5", "255.255.255.255", 17, 68, 67, False) is None
    calls = {relation("10.0.0.5", "10.0.0.6", 17, 40000 + index, 50000 + index, False) for index in range(50)}
    assert calls == {("10.0.0.5", "10.0.0.6", 17, 0)}
    assert relation("10.0.0.6", "10.0.0.5", 1, 0, 2048, False) == ("10.0.0.5", "10.0.0.6", 1, 0)
    assert service_name(1, 0) == "ICMP" and service_name(6, 443) == "HTTPS" and service_name(6, 0) == ""
