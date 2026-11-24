from netreport.config import AppConfig


def test_exact_host_match_is_allowed():
    cfg = AppConfig(allowed_targets=["192.168.7.5"])
    assert cfg.is_target_allowed("192.168.7.5")


def test_host_outside_allowed_targets_is_rejected():
    cfg = AppConfig(allowed_targets=["192.168.7.5"])
    assert not cfg.is_target_allowed("192.168.7.6")


def test_host_inside_allowed_cidr_is_allowed():
    cfg = AppConfig(allowed_targets=["10.0.205.0/24"])
    assert cfg.is_target_allowed("10.0.205.150")


def test_host_outside_allowed_cidr_is_rejected():
    cfg = AppConfig(allowed_targets=["10.0.205.0/24"])
    assert not cfg.is_target_allowed("10.0.206.150")


def test_cidr_target_inside_allowed_cidr_is_allowed():
    cfg = AppConfig(allowed_targets=["10.0.205.0/24"])
    assert cfg.is_target_allowed("10.0.205.0/24")
    assert cfg.is_target_allowed("10.0.205.128/25")


def test_wider_cidr_target_is_rejected_even_if_overlapping():
    cfg = AppConfig(allowed_targets=["10.0.205.0/24"])
    assert not cfg.is_target_allowed("10.0.0.0/16")


def test_garbage_target_is_rejected():
    cfg = AppConfig(allowed_targets=["10.0.205.0/24"])
    assert not cfg.is_target_allowed("not-an-ip")
