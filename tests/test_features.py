"""Unit tests for URL validation and lexical feature extraction."""

import pytest

from app.features import (
    FEATURE_NAMES,
    classify_network_scope,
    extract_feature_vector,
    extract_features,
    is_valid_url,
    validate_and_normalize_url,
)


def test_feature_names_match_extracted_keys():
    features = extract_features("https://example.com/path")
    assert list(features.keys()) == FEATURE_NAMES
    vector = extract_feature_vector("https://example.com/path")
    assert len(vector) == len(FEATURE_NAMES)
    assert len(FEATURE_NAMES) == 31


def test_extract_features_phishing_indicators():
    url = "http://192.168.1.25/login-verify/paypal?account=1234"
    features = extract_features(url)

    assert features["url_length"] == len(url)
    assert features["hostname_length"] == len("192.168.1.25")
    assert features["num_dots"] == 3
    assert features["num_hyphens"] == 1
    assert features["num_digits"] == 13
    assert features["num_special_chars"] > 0
    assert features["is_https"] == 0
    assert features["has_ip_address"] == 1
    assert features["has_punycode"] == 0
    assert features["suspicious_keyword_count"] >= 4  # login, verify, paypal, account
    assert features["url_entropy"] > 0.0
    assert features["num_subdomains"] == 0
    assert features["tld_length"] == 0
    assert features["path_depth"] == 2
    assert features["num_query_params"] == 1
    assert features["query_length"] == len("account=1234")


def test_extract_features_punycode_and_https():
    url = "https://xn--pple-43d.com/"
    features = extract_features(url)

    assert features["is_https"] == 1
    assert features["has_ip_address"] == 0
    assert features["has_punycode"] == 1
    assert features["suspicious_keyword_count"] == 0
    assert features["num_subdomains"] == 0
    assert features["tld_length"] == 3


def test_extract_new_day2_structural_features():
    url = (
        "https://user:pass@login.secure.account-verify.example.online:8443"
        "/a/b/payload.exe?next=https%3A%2F%2Fevil.test&step=2#confirm"
    )
    features = extract_features(url)

    assert features["num_subdomains"] == 3  # login, secure, account-verify
    assert features["path_depth"] == 3  # a, b, payload.exe
    assert features["num_query_params"] == 2  # next, step
    assert features["query_length"] == len("next=https%3A%2F%2Fevil.test&step=2")
    assert features["has_fragment"] == 1
    assert features["has_suspicious_file_ext"] == 1  # .exe
    assert features["has_non_standard_port"] == 1  # 8443 on https
    assert features["encoded_char_count"] == 3  # %3A, %2F, %2F
    assert features["tld_length"] == len("online")
    assert features["has_unusual_hostname"] == 1  # userinfo + 3 subdomains


def test_standard_ports_and_clean_url_features():
    url = "https://docs.python.org:443/3/library/urllib.parse.html"
    features = extract_features(url)

    assert features["num_subdomains"] == 1  # docs
    assert features["path_depth"] == 3
    assert features["num_query_params"] == 0
    assert features["query_length"] == 0
    assert features["has_fragment"] == 0
    assert features["has_suspicious_file_ext"] == 0
    assert features["has_non_standard_port"] == 0  # 443 is standard for https
    assert features["encoded_char_count"] == 0
    assert features["tld_length"] == 3
    assert features["has_unusual_hostname"] == 0


def test_unusual_hostname_flags_excess_hyphens_and_digits():
    hyphenated = extract_features("https://secure-account-verify-portal.example.com/")
    digit_heavy = extract_features("https://host1234567.example.com/")
    normal = extract_features("https://my-site.example.com/")

    assert hyphenated["has_unusual_hostname"] == 1
    assert digit_heavy["has_unusual_hostname"] == 1
    assert normal["has_unusual_hostname"] == 0


@pytest.mark.parametrize(
    "valid_url",
    [
        "https://google.com/",
        "http://example.org/login?next=/home",
        "https://sub.domain.co.uk:8443/path",
        "http://192.168.0.1/admin",
        "  https://github.com/cehpoint  ",
    ],
)
def test_valid_urls_accepted(valid_url: str):
    assert is_valid_url(valid_url) is True
    normalized = validate_and_normalize_url(valid_url)
    assert normalized == valid_url.strip()


@pytest.mark.parametrize(
    "invalid_url",
    [
        "",
        "   ",
        "not-a-url",
        "example.com",
        "ftp://example.com/file",
        "http://",
        "https://bad domain.com/",
        "https://singlelabel/",
        "https://example.com:99999/",
    ],
)
def test_invalid_urls_rejected(invalid_url: str):
    assert is_valid_url(invalid_url) is False
    with pytest.raises(ValueError):
        validate_and_normalize_url(invalid_url)


def test_generalization_features_uuid_brand_impersonation_and_local_scope():
    assert validate_and_normalize_url("https://ant.apache.org") == "https://ant.apache.org/"
    assert validate_and_normalize_url("http://localhost:8000/admin/index.html") == "http://localhost:8000/admin/index.html"

    uuid_feats = extract_features("https://chatgpt.com/c/6b1954b4-5610-83e8-a1ce-35b98f7d903a")
    assert uuid_feats["has_uuid_in_path"] == 1
    assert uuid_feats["hostname_digits"] == 0
    assert uuid_feats["brand_in_subdomain"] == 0

    real_sub_feats = extract_features("https://web.whatsapp.com/")
    assert real_sub_feats["brand_in_subdomain"] == 0
    assert real_sub_feats["has_free_hosting_suffix"] == 0

    spoof1 = extract_features("https://chatgpt.com.evil.example/login")
    spoof2 = extract_features("https://web.whatsapp.com.evil.example/login")
    assert spoof1["brand_in_subdomain"] == 1
    assert spoof2["brand_in_subdomain"] == 1

    free_host = extract_features("https://verify-login.blogspot.com/")
    assert free_host["has_free_hosting_suffix"] == 1

    assert classify_network_scope("127.0.0.1") == "loopback"
    assert classify_network_scope("localhost") == "loopback"
    assert classify_network_scope("192.168.1.50") == "private_ip"
    assert classify_network_scope("google.com") == "public"
