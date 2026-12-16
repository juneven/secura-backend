import csv
import json
import re
import hashlib
import ipaddress

from pathlib import Path
from collections import Counter
from datetime import datetime, timezone
from urllib.parse import urlsplit

import tldextract


# ==========================================
# 1. CONFIGURATION
# ==========================================

BASE_DIR = Path(__file__).resolve().parents[1]

RAW_DIR = BASE_DIR / "datasets" / "raw"
PROCESSED_DIR = BASE_DIR / "datasets" / "processed"
REPORT_DIR = BASE_DIR / "reports"

OUTPUT_FILE = REPORT_DIR / "dataset_inspection_v3.json"

DATASET_FILES = {
    "tranco": RAW_DIR / "tranco.csv",
    "umbrella": RAW_DIR / "umbrella.csv",
    "phishtank": RAW_DIR / "phishtank.csv",
    "phishtank_new": RAW_DIR / "phishtank_new.csv",
    "urlhaus": RAW_DIR / "urlhaus.csv",
    "urlhaus_new": RAW_DIR / "urlhaus_new.csv"
}

HOSTNAME_TYPES = (
    "root_domain",
    "www_only",
    "www_with_other_subdomain",
    "other_subdomain",
    "ip_address",
    "unknown_suffix"
)

EXTRACTOR = tldextract.TLDExtract(
    suffix_list_urls=(),
    cache_dir=None,
    include_psl_private_domains=True
)


# ==========================================
# 2. FILE UTILITIES
# ==========================================

def sha256_file(path):
    digest = hashlib.sha256()

    with path.open("rb") as file:
        for chunk in iter(
            lambda: file.read(1024 * 1024),
            b""
        ):
            digest.update(chunk)

    return digest.hexdigest()


def file_information(path):
    return {
        "filename": path.name,
        "size_bytes": path.stat().st_size,
        "size_mb": round(
            path.stat().st_size / (1024 * 1024),
            4
        ),
        "sha256": sha256_file(path)
    }


def normalize_header(value):
    return (
        value.strip()
        .lstrip("\ufeff")
        .lstrip("#")
        .strip()
        .lower()
    )


# ==========================================
# 3. HOSTNAME ANALYSIS
# ==========================================

def analyze_hostname(hostname):

    if not isinstance(hostname, str):
        return None

    hostname = hostname.strip().lower().rstrip(".")

    if not hostname:
        return None

    try:
        address = ipaddress.ip_address(hostname)

        return {
            "hostname": str(address),
            "domain_group": str(address),
            "hostname_type": "ip_address",
            "is_indonesian": False
        }

    except ValueError:
        pass

    try:
        hostname = hostname.encode(
            "idna"
        ).decode("ascii")

    except UnicodeError:
        return None

    if len(hostname) > 253:
        return None

    labels = hostname.split(".")

    if len(labels) < 2:
        return None

    for label in labels:

        if not re.fullmatch(
            r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?",
            label
        ):
            return None

    extracted = EXTRACTOR(hostname)

    if not extracted.domain or not extracted.suffix:

        return {
            "hostname": hostname,
            "domain_group": hostname,
            "hostname_type": "unknown_suffix",
            "is_indonesian": False
        }

    domain_group = (
        extracted.domain + "." + extracted.suffix
    )

    subdomain = extracted.subdomain

    if not subdomain:
        hostname_type = "root_domain"

    elif subdomain == "www":
        hostname_type = "www_only"

    elif subdomain.startswith("www."):
        hostname_type = "www_with_other_subdomain"

    else:
        hostname_type = "other_subdomain"

    return {
        "hostname": hostname,
        "domain_group": domain_group,
        "hostname_type": hostname_type,
        "is_indonesian": domain_group.endswith(".id")
    }


def analyze_url(url):

    if not isinstance(url, str):
        return None

    url = url.strip()

    if not url:
        return None

    if "\\" in url:
        return None

    if any(
        char.isspace()
        or ord(char) < 32
        or ord(char) == 127
        for char in url
    ):
        return None

    try:
        parsed = urlsplit(url)

        if parsed.scheme not in {"http", "https"}:
            return None

        if not parsed.hostname:
            return None

        # Validate explicit port.
        _ = parsed.port

        information = analyze_hostname(
            parsed.hostname
        )

        if information is None:
            return None

        return {
            **information,
            "url": url
        }

    except (ValueError, UnicodeError):
        return None


# ==========================================
# 4. STATISTICS CONTAINER
# ==========================================

class DatasetStatistics:

    def __init__(self):

        self.total_records = 0
        self.accepted_records = 0

        self.rejected = Counter()
        self.metadata = Counter()

        self.hostnames = set()
        self.domain_groups = set()
        self.urls = set()

        self.hostname_types = Counter()
        self.unique_hostname_types = Counter()

        self.indonesian_hostnames = set()
        self.non_indonesian_hostnames = set()

    def add(self, information, url=None):

        self.accepted_records += 1

        hostname = information["hostname"]

        domain_group = information["domain_group"]

        hostname_type = information["hostname_type"]

        self.hostname_types[hostname_type] += 1

        if hostname not in self.hostnames:

            self.unique_hostname_types[
                hostname_type
            ] += 1

        self.hostnames.add(hostname)

        self.domain_groups.add(domain_group)

        if information["is_indonesian"]:

            self.indonesian_hostnames.add(
                hostname
            )

        else:

            self.non_indonesian_hostnames.add(
                hostname
            )

        if url is not None:
            self.urls.add(url)

    def summary(self, has_urls=False):

        total_unique = len(self.hostnames)

        distribution = {}

        for hostname_type in HOSTNAME_TYPES:

            count = self.unique_hostname_types[
                hostname_type
            ]

            distribution[hostname_type] = {
                "count": count,
                "percentage": round(
                    count / total_unique * 100,
                    4
                ) if total_unique else 0.0
            }

        return {
            "total_records": self.total_records,

            "accepted_records": self.accepted_records,

            "rejected_records": sum(
                self.rejected.values()
            ),

            "rejection_reasons": dict(
                self.rejected
            ),

            "unique_hostnames": total_unique,

            "unique_domain_groups": len(
                self.domain_groups
            ),

            "repeated_hostname_records": (
                self.accepted_records - total_unique
            ),

            "unique_urls": (
                len(self.urls)
                if has_urls
                else None
            ),

            "duplicate_url_records": (
                self.accepted_records - len(self.urls)
                if has_urls
                else None
            ),

            "hostname_distribution_all_records": dict(
                self.hostname_types
            ),

            "unique_hostname_distribution": (
                distribution
            ),

            "indonesian_hostnames": len(
                self.indonesian_hostnames
            ),

            "non_indonesian_hostnames": len(
                self.non_indonesian_hostnames
            ),

            "metadata_distribution": dict(
                self.metadata
            )
        }


# ==========================================
# 5. TRANCO & UMBRELLA INSPECTION
# ==========================================

def inspect_ranked_dataset(path):

    statistics = DatasetStatistics()

    with path.open(
        encoding="utf-8-sig",
        newline=""
    ) as file:

        reader = csv.reader(file)

        for row in reader:

            if not row:
                continue

            if row[0].strip().startswith("#"):
                continue

            if normalize_header(row[0]) == "rank":
                continue

            statistics.total_records += 1

            if len(row) < 2:

                statistics.rejected[
                    "invalid_columns"
                ] += 1

                continue

            if not row[0].strip().isdigit():

                statistics.rejected[
                    "invalid_rank"
                ] += 1

                continue

            information = analyze_hostname(
                row[1]
            )

            if information is None:

                statistics.rejected[
                    "invalid_hostname"
                ] += 1

                continue

            statistics.add(information)

    return statistics


# ==========================================
# 6. MALICIOUS CSV HEADER HANDLING
# ==========================================

def find_csv_header(file):

    for line in file:

        if not line.strip():
            continue

        columns = next(
            csv.reader([line])
        )

        normalized = [
            normalize_header(value)
            for value in columns
        ]

        if "url" in normalized:

            return normalized

        if line.lstrip().startswith("#"):
            continue

        raise RuntimeError(
            "CSV header containing url was not found."
        )

    raise RuntimeError(
        "Dataset is empty or header is missing."
    )


# ==========================================
# 7. PHISHTANK INSPECTION
# ==========================================

def inspect_phishtank(path):

    statistics = DatasetStatistics()

    with path.open(
        encoding="utf-8-sig",
        newline=""
    ) as file:

        fields = find_csv_header(file)

        required_fields = {
            "url",
            "verified",
            "online"
        }

        if not required_fields.issubset(fields):

            raise RuntimeError(
                f"Unexpected PhishTank header: {path.name}"
            )

        reader = csv.DictReader(
            file,
            fieldnames=fields
        )

        for row in reader:

            statistics.total_records += 1

            verified = (
                row.get("verified") or ""
            ).strip().lower()

            online = (
                row.get("online") or ""
            ).strip().lower()

            statistics.metadata[
                "verified:" + verified
            ] += 1

            statistics.metadata[
                "online:" + online
            ] += 1

            if verified != "yes":

                statistics.rejected[
                    "not_verified"
                ] += 1

                continue

            if online != "yes":

                statistics.rejected[
                    "not_online"
                ] += 1

                continue

            information = analyze_url(
                row.get("url")
            )

            if information is None:

                statistics.rejected[
                    "invalid_url"
                ] += 1

                continue

            statistics.add(
                information,
                information["url"]
            )

    return statistics


# ==========================================
# 8. URLHAUS INSPECTION
# ==========================================

def inspect_urlhaus(path):

    statistics = DatasetStatistics()

    with path.open(
        encoding="utf-8-sig",
        newline=""
    ) as file:

        fields = find_csv_header(file)

        required_fields = {
            "url",
            "url_status",
            "threat"
        }

        if not required_fields.issubset(fields):

            raise RuntimeError(
                f"Unexpected URLhaus header: {path.name}"
            )

        reader = csv.DictReader(
            file,
            fieldnames=fields
        )

        for row in reader:

            url = (
                row.get("url") or ""
            ).strip()

            row_id = (
                row.get("id") or ""
            ).strip()

            if row_id.startswith("#"):
                continue

            if not url and not row_id:
                continue

            statistics.total_records += 1

            threat = (
                row.get("threat") or ""
            ).strip().lower()

            status = (
                row.get("url_status") or ""
            ).strip().lower()

            statistics.metadata[
                "threat:" + threat
            ] += 1

            statistics.metadata[
                "status:" + status
            ] += 1

            if threat != "malware_download":

                statistics.rejected[
                    "unsupported_threat"
                ] += 1

                continue

            # Include recorded online and offline
            # malware URLs for availability analysis.
            if status not in {"online", "offline"}:

                statistics.rejected[
                    "unsupported_status"
                ] += 1

                continue

            information = analyze_url(url)

            if information is None:

                statistics.rejected[
                    "invalid_url"
                ] += 1

                continue

            statistics.add(
                information,
                information["url"]
            )

    return statistics


# ==========================================
# 9. PREVIOUS DATASET DOMAIN GROUPS
# ==========================================

def load_previous_domains():

    previous = {}

    for filename in [
        "train.csv",
        "validation.csv",
        "test.csv",
        "train_v2.csv"
    ]:

        path = PROCESSED_DIR / filename

        if not path.exists():

            raise FileNotFoundError(
                f"Required previous dataset missing: {filename}"
            )

        groups = set()
        total_records = 0

        with path.open(
            encoding="utf-8-sig",
            newline=""
        ) as file:

            reader = csv.DictReader(file)

            if "domain_group" not in (
                reader.fieldnames or []
            ):

                raise RuntimeError(
                    f"domain_group column missing: {filename}"
                )

            for row in reader:

                total_records += 1

                group = (
                    row.get("domain_group") or ""
                ).strip().lower()

                if not group:

                    raise RuntimeError(
                        f"Empty domain_group: {filename}"
                    )

                groups.add(group)

        if not groups:

            raise RuntimeError(
                f"Empty previous dataset: {filename}"
            )

        previous[filename] = {
            "groups": groups,
            "total_records": total_records,
            "sha256": sha256_file(path)
        }

    return previous


# ==========================================
# 10. MERGED SOURCE ANALYSIS
# ==========================================

def combine_sources(statistics, source_names):

    hostnames = set()
    domain_groups = set()
    urls = set()

    for name in source_names:

        if name not in statistics:
            continue

        source = statistics[name]

        hostnames.update(source.hostnames)

        domain_groups.update(
            source.domain_groups
        )

        urls.update(source.urls)

    return {
        "hostnames": hostnames,
        "domain_groups": domain_groups,
        "urls": urls
    }


def summarize_hostnames(hostnames):

    counts = Counter()
    groups_by_type = {
        name: set()
        for name in HOSTNAME_TYPES
    }

    indonesia = 0

    for hostname in hostnames:

        information = analyze_hostname(
            hostname
        )

        if information is None:
            continue

        hostname_type = information[
            "hostname_type"
        ]

        counts[hostname_type] += 1

        groups_by_type[hostname_type].add(
            information["domain_group"]
        )

        if information["is_indonesian"]:
            indonesia += 1

    total = len(hostnames)

    return {
        "unique_hostnames": total,

        "hostname_distribution": {
            name: {
                "count": counts[name],

                "percentage": round(
                    counts[name] / total * 100,
                    4
                ) if total else 0.0,

                "unique_domain_groups": len(
                    groups_by_type[name]
                )
            }
            for name in HOSTNAME_TYPES
        },

        "indonesian_hostnames": indonesia,

        "non_indonesian_hostnames": (
            total - indonesia
        )
    }


# ==========================================
# 11. OVERLAP ANALYSIS
# ==========================================

def analyze_overlaps(
    statistics,
    benign,
    phishing,
    malware,
    previous
):

    malicious_hosts = (
        phishing["hostnames"]
        | malware["hostnames"]
    )

    malicious_groups = (
        phishing["domain_groups"]
        | malware["domain_groups"]
    )

    hostname_conflicts = (
        benign["hostnames"]
        & malicious_hosts
    )

    domain_conflicts = (
        benign["domain_groups"]
        & malicious_groups
    )

    same_source_overlaps = {}

    for old, new in [
        ("phishtank", "phishtank_new"),
        ("urlhaus", "urlhaus_new")
    ]:

        if old not in statistics:
            continue

        if new not in statistics:
            continue

        left = statistics[old]
        right = statistics[new]

        same_source_overlaps[
            old + "_vs_" + new
        ] = {
            "shared_urls": len(
                left.urls & right.urls
            ),

            "shared_hostnames": len(
                left.hostnames & right.hostnames
            ),

            "shared_domain_groups": len(
                left.domain_groups
                & right.domain_groups
            ),

            "new_unique_hostnames": len(
                right.hostnames - left.hostnames
            ),

            "new_unique_domain_groups": len(
                right.domain_groups
                - left.domain_groups
            )
        }

    previous_overlaps = {}

    for filename, item in previous.items():

        groups = item["groups"]

        previous_overlaps[filename] = {
            "previous_domain_groups": len(groups),

            "benign_overlap": len(
                benign["domain_groups"] & groups
            ),

            "phishing_overlap": len(
                phishing["domain_groups"] & groups
            ),

            "malware_overlap": len(
                malware["domain_groups"] & groups
            )
        }

    return {
        "benign_malicious_hostname_conflicts": len(
            hostname_conflicts
        ),

        "benign_malicious_domain_conflicts": len(
            domain_conflicts
        ),

        "phishing_malware_hostname_overlap": len(
            phishing["hostnames"]
            & malware["hostnames"]
        ),

        "phishing_malware_domain_overlap": len(
            phishing["domain_groups"]
            & malware["domain_groups"]
        ),

        "same_source_snapshot_overlaps": (
            same_source_overlaps
        ),

        "previous_dataset_overlaps": (
            previous_overlaps
        )
    }


# ==========================================
# 12. CANDIDATE AVAILABILITY
# ==========================================

def filter_hostnames(
    hostnames,
    excluded_groups,
    excluded_hostnames=None
):

    excluded_hostnames = (
        excluded_hostnames or set()
    )

    selected = set()

    for hostname in hostnames:

        if hostname in excluded_hostnames:
            continue

        information = analyze_hostname(
            hostname
        )

        if information is None:
            continue

        if information["domain_group"] in (
            excluded_groups
        ):
            continue

        if information["hostname_type"] == (
            "unknown_suffix"
        ):
            continue

        selected.add(hostname)

    return selected


def analyze_candidate_availability(
    benign,
    phishing,
    malware,
    previous
):

    malicious_groups = (
        phishing["domain_groups"]
        | malware["domain_groups"]
    )

    old_evaluation_groups = (
        previous["validation.csv"]["groups"]
        | previous["test.csv"]["groups"]
    )

    all_previous_groups = set()

    for item in previous.values():

        all_previous_groups.update(
            item["groups"]
        )

    pools = {
        "benign": benign["hostnames"],
        "phishing": phishing["hostnames"],
        "malware": malware["hostnames"]
    }

    reports = {}

    for name, hostnames in pools.items():

        training_exclusions = set(
            old_evaluation_groups
        )

        evaluation_exclusions = set(
            all_previous_groups
        )

        if name == "benign":

            training_exclusions.update(
                malicious_groups
            )

            evaluation_exclusions.update(
                malicious_groups
            )

        training_candidates = filter_hostnames(
            hostnames,
            training_exclusions
        )

        evaluation_candidates = filter_hostnames(
            hostnames,
            evaluation_exclusions
        )

        reports[name] = {
            "training_candidate_pool": (
                summarize_hostnames(
                    training_candidates
                )
            ),

            "new_evaluation_candidate_pool": (
                summarize_hostnames(
                    evaluation_candidates
                )
            )
        }

    return reports


# ==========================================
# 13. OUTPUT REPORT
# ==========================================

def save_report(report):

    REPORT_DIR.mkdir(
        parents=True,
        exist_ok=True
    )

    temporary = OUTPUT_FILE.with_suffix(
        ".tmp"
    )

    with temporary.open(
        "w",
        encoding="utf-8"
    ) as file:

        json.dump(
            report,
            file,
            indent=4,
            ensure_ascii=False,
            allow_nan=False
        )

    temporary.replace(OUTPUT_FILE)


# ==========================================
# 14. TERMINAL SUMMARY
# ==========================================

def print_dataset_summary(name, summary):

    print("\n" + "=" * 65)
    print("DATASET:", name)
    print("=" * 65)

    print(
        "Total records:",
        summary["total_records"]
    )

    print(
        "Accepted records:",
        summary["accepted_records"]
    )

    print(
        "Unique hostnames:",
        summary["unique_hostnames"]
    )

    print(
        "Unique domain groups:",
        summary["unique_domain_groups"]
    )

    print("\nUnique hostname distribution:")

    for name, item in summary[
        "unique_hostname_distribution"
    ].items():

        print(
            f"  {name:<28}"
            f"{item['count']:>10,} "
            f"({item['percentage']:.2f}%)"
        )


# ==========================================
# 15. MAIN PIPELINE
# ==========================================

def main():

    print(
        "\n========== SECURA DATASET INSPECTION V3 =========="
    )

    required_sources = [
        "tranco",
        "umbrella",
        "phishtank",
        "urlhaus"
    ]

    missing_required = [
        name
        for name in required_sources
        if not DATASET_FILES[name].is_file()
    ]

    if missing_required:

        raise FileNotFoundError(
            "Missing required datasets: "
            + ", ".join(missing_required)
        )

    statistics = {}

    dataset_reports = {}

    missing_optional = []

    for name, path in DATASET_FILES.items():

        if not path.is_file():

            missing_optional.append(name)

            continue

        print("\nInspecting:", path.name)

        initial_file_info = file_information(
            path
        )

        if name in {"tranco", "umbrella"}:

            result = inspect_ranked_dataset(
                path
            )

            has_urls = False

        elif name.startswith("phishtank"):

            result = inspect_phishtank(
                path
            )

            has_urls = True

        elif name.startswith("urlhaus"):

            result = inspect_urlhaus(
                path
            )

            has_urls = True

        else:
            continue

        if sha256_file(path) != initial_file_info[
            "sha256"
        ]:

            raise RuntimeError(
                f"Dataset changed during inspection: {path.name}"
            )

        statistics[name] = result

        summary = result.summary(
            has_urls=has_urls
        )

        dataset_reports[name] = {
            **initial_file_info,
            **summary
        }

        print_dataset_summary(
            name,
            summary
        )

    print(
        "\nLoading previous dataset domain groups..."
    )

    previous = load_previous_domains()

    print(
        "\nAnalyzing combined source availability..."
    )

    benign = combine_sources(
        statistics,
        ["tranco", "umbrella"]
    )

    phishing = combine_sources(
        statistics,
        ["phishtank", "phishtank_new"]
    )

    malware = combine_sources(
        statistics,
        ["urlhaus", "urlhaus_new"]
    )

    overlaps = analyze_overlaps(
        statistics,
        benign,
        phishing,
        malware,
        previous
    )

    availability = analyze_candidate_availability(
        benign,
        phishing,
        malware,
        previous
    )

    report = {
        "inspection_time": datetime.now(
            timezone.utc
        ).isoformat(),

        "dataset_version": "3.0.0",

        "sources": [
            "tranco",
            "umbrella",
            "phishtank",
            "urlhaus"
        ],

        "excluded_sources": [
            "common_crawl",
            "openphish"
        ],

        "missing_optional_datasets": (
            missing_optional
        ),

        "datasets": dataset_reports,

        "combined_sources": {
            "benign": {
                **summarize_hostnames(
                    benign["hostnames"]
                ),

                "unique_domain_groups": len(
                    benign["domain_groups"]
                ),

                "verified_benign": False
            },

            "phishing": {
                **summarize_hostnames(
                    phishing["hostnames"]
                ),

                "unique_urls": len(
                    phishing["urls"]
                ),

                "unique_domain_groups": len(
                    phishing["domain_groups"]
                )
            },

            "malware": {
                **summarize_hostnames(
                    malware["hostnames"]
                ),

                "unique_urls": len(
                    malware["urls"]
                ),

                "unique_domain_groups": len(
                    malware["domain_groups"]
                )
            }
        },

        "overlap_analysis": overlaps,

        "candidate_availability": availability,

        "previous_datasets": {
            filename: {
                "total_records": item[
                    "total_records"
                ],

                "unique_domain_groups": len(
                    item["groups"]
                ),

                "sha256": item["sha256"]
            }
            for filename, item in previous.items()
        },

        "dataset_license_status": {
            name: "manual_review_required"
            for name in [
                "tranco",
                "umbrella",
                "phishtank",
                "urlhaus"
            ]
        },

        "datasets_modified": False,

        "training_performed": False,

        "target_websites_visited": False,

        "limitations": [
            "Tranco and Umbrella provide hostname candidates, not verified benign labels.",
            "Recorded DNS popularity does not prove hostname safety.",
            "URLhaus offline URLs describe historically reported threats.",
            "Hostname overlap does not always imply incorrect source labels.",
            "Candidate pools are availability estimates and are not final dataset splits.",
            "Training and evaluation candidate pools can overlap until final splitting.",
            "Phishing and malware cross-source conflicts require resolution.",
            "Previous screening domains must be excluded during dataset preparation.",
            "Commercial-use permissions require manual verification.",
            "No production approval is granted."
        ]
    }

    save_report(report)

    print(
        "\n========== CROSS-SOURCE OVERLAP =========="
    )

    print(
        "Benign-malicious hostname conflicts:",
        overlaps[
            "benign_malicious_hostname_conflicts"
        ]
    )

    print(
        "Benign-malicious domain conflicts:",
        overlaps[
            "benign_malicious_domain_conflicts"
        ]
    )

    print(
        "\n========== V3 CANDIDATE AVAILABILITY =========="
    )

    for name, item in availability.items():

        print("\nCategory:", name)

        for pool_name, pool in item.items():

            print("\nPool:", pool_name)

            print(
                "Unique hostnames:",
                pool["unique_hostnames"]
            )

            for hostname_type, value in pool[
                "hostname_distribution"
            ].items():

                print(
                    f"  {hostname_type:<28}"
                    f"{value['count']:>10,}"
                )

    print("\nReport saved:", OUTPUT_FILE)

    print("Datasets modified: NO")

    print("Training performed: NO")

    print("Target websites visited: NO")

    print(
        "========== INSPECTION COMPLETED =========="
    )


if __name__ == "__main__":
    main()