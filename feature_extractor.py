import re
import tldextract
from urllib.parse import urlparse

SUSPICIOUS_WORDS = [
    "login",
    "signin",
    "verify",
    "secure",
    "update",
    "account",
    "password",
    "bank",
    "wallet",
    "confirm",
    "payment",
    "paypal",
    "amazon",
    "netflix"
]


def extract_features(url):

    parsed = urlparse(url)

    ext = tldextract.extract(url)

    domain = ext.domain
    subdomain = ext.subdomain
    suffix = ext.suffix

    features = []

    # 1
    features.append(len(url))

    # 2
    features.append(len(domain))

    # 3
    features.append(len(subdomain))

    # 4
    features.append(len(parsed.path))

    # 5
    features.append(url.count('.'))

    # 6
    features.append(url.count('-'))

    # 7
    features.append(url.count('_'))

    # 8
    features.append(url.count('/'))

    # 9
    features.append(url.count('?'))

    # 10
    features.append(url.count('='))

    # 11
    features.append(url.count('&'))

    # 12
    features.append(url.count('%'))

    # 13
    features.append(sum(c.isdigit() for c in url))

    # 14
    features.append(sum(c.isalpha() for c in url))

    # 15
    features.append(
        1 if url.startswith("https") else 0
    )

    # 16
    features.append(
        1 if '@' in url else 0
    )

    # 17
    features.append(
        1 if re.search(
            r'(\d{1,3}\.){3}\d{1,3}',
            url
        )
        else 0
    )

    # 18
    features.append(len(suffix))

    # 19
    features.append(len(parsed.query))

    # 20
    features.append(len(parsed.fragment))

    # 21
    features.append(
        len(
            re.findall(
                r'[!@#$%^&*(),]',
                url
            )
        )
    )

    # 22
    suspicious_count = 0

    for word in SUSPICIOUS_WORDS:

        if word in url.lower():
            suspicious_count += 1

    features.append(suspicious_count)

    # 23
    features.append(
        len(subdomain.split('.'))
        if subdomain else 0
    )

    # 24
    features.append(
        1 if "http://" in url else 0
    )

    # 25
    features.append(
        1 if "//" in parsed.path else 0
    )

    return features