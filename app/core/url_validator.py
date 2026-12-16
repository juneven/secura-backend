import re
import idna
import ipaddress

from urllib.parse import urlsplit, urlunsplit


MAX_URL_LENGTH = 8192

ALLOWED_SCHEMES = {"http", "https"}

BLOCKED_SUFFIXES = {
    "localhost",
    "local",
    "internal",
    "home.arpa"
}


class URLValidationError(ValueError):
    pass


def validate_url(url):

    if not isinstance(url, str):
        raise URLValidationError("invalid_input_type")

    if any(
        ord(char) < 32 or ord(char) == 127
        for char in url
    ):
        raise URLValidationError("invalid_characters")

    url = url.strip()

    if not url:
        raise URLValidationError("empty_url")

    if len(url) > MAX_URL_LENGTH:
        raise URLValidationError("url_too_long")

    if any(char.isspace() for char in url):
        raise URLValidationError("invalid_whitespace")

    if "\\" in url:
        raise URLValidationError("invalid_separator")

    if re.search(r"%(?![0-9a-fA-F]{2})", url):
        raise URLValidationError("invalid_percent_encoding")

    try:

        parsed = urlsplit(url)

        hostname = parsed.hostname

        port = parsed.port

    except ValueError:

        raise URLValidationError(
            "invalid_url_structure"
        ) from None

    scheme = parsed.scheme.lower()

    if scheme not in ALLOWED_SCHEMES:
        raise URLValidationError("unsupported_scheme")

    if not hostname:
        raise URLValidationError("missing_hostname")

    if (
        parsed.username is not None
        or parsed.password is not None
    ):
        raise URLValidationError(
            "embedded_credentials"
        )

    if "%" in hostname:
        raise URLValidationError(
            "invalid_hostname_encoding"
        )

    if parsed.netloc.endswith(":"):
        raise URLValidationError("invalid_port")

    if port == 0:
        raise URLValidationError("invalid_port")

    hostname = hostname.lower()

    is_ip = False

    # IP address validation

    try:

        address = ipaddress.ip_address(hostname)

    except ValueError:

        address = None

    if address is not None:

        if (
            not address.is_global
            or address.is_multicast
            or address.is_reserved
            or address.is_unspecified
        ):
            raise URLValidationError(
                "non_public_ip_address"
            )

        hostname = address.compressed

        is_ip = True

        netloc = (
            f"[{hostname}]"
            if address.version == 6
            else hostname
        )

    else:

        if ":" in hostname:
            raise URLValidationError(
                "invalid_ip_address"
            )

        # Normalize internationalized domains.

        try:

            hostname = idna.encode(
                hostname,
                uts46=True,
                std3_rules=True
            ).decode("ascii")

        except (idna.IDNAError, UnicodeError):

            raise URLValidationError(
                "invalid_hostname"
            ) from None

        if hostname.endswith("."):
            hostname = hostname[:-1]

        labels = hostname.split(".")

        if len(labels) < 2:
            raise URLValidationError(
                "invalid_public_hostname"
            )

        if len(hostname) > 253:
            raise URLValidationError(
                "hostname_too_long"
            )

        # Reject ambiguous numeric hostnames.

        if re.fullmatch(
            r"(?:[0-9]+|0x[0-9a-f]+)",
            labels[-1],
            flags=re.IGNORECASE
        ):
            raise URLValidationError(
                "ambiguous_numeric_hostname"
            )

        for suffix in BLOCKED_SUFFIXES:

            if (
                hostname == suffix
                or hostname.endswith("." + suffix)
            ):
                raise URLValidationError(
                    "local_hostname_not_supported"
                )

        netloc = hostname

    if port is not None:
        netloc = f"{netloc}:{port}"

    normalized_url = urlunsplit((
        scheme,
        netloc,
        parsed.path,
        parsed.query,
        parsed.fragment
    ))

    if len(normalized_url) > MAX_URL_LENGTH:
        raise URLValidationError("url_too_long")

    return {
        "normalized_url": normalized_url,
        "scheme": scheme,
        "hostname": hostname,
        "port": port,
        "path": parsed.path,
        "query": parsed.query,
        "fragment": parsed.fragment,
        "is_ip": is_ip,
        "is_https": scheme == "https",
        "has_punycode": any(
            label.startswith("xn--")
            for label in hostname.split(".")
        )
    }