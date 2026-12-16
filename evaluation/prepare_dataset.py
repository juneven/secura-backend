import csv
import json
import random
import hashlib
import ipaddress
import re

from pathlib import Path
from collections import Counter
from datetime import datetime, timezone
from urllib.parse import urlsplit
from importlib.metadata import version

import tldextract


# ==========================================
# 1. CONFIGURATION
# ==========================================

BASE_DIR = Path(__file__).resolve().parent.parent

RAW_DIR = BASE_DIR / "datasets" / "raw"
PROCESSED_DIR = BASE_DIR / "datasets" / "processed"
REPORT_DIR = BASE_DIR / "reports"

PROCESSED_DIR.mkdir(parents=True, exist_ok=True)
REPORT_DIR.mkdir(parents=True, exist_ok=True)

TRANCO_FILE = RAW_DIR / "tranco.csv"
PHISHTANK_FILE = RAW_DIR / "phishtank.csv"
URLHAUS_FILE = RAW_DIR / "urlhaus.csv"

INSPECTION_FILE = REPORT_DIR / "dataset_inspection.json"

SCREENING_FILE = BASE_DIR / "ph5_test_results.json"

VALIDATION_FILE = PROCESSED_DIR / "validation.csv"
TEST_FILE = PROCESSED_DIR / "test.csv"

REPORT_FILE = REPORT_DIR / "dataset_preparation.json"

SEED = 42

rng = random.Random(SEED)

# Restrict benign candidates to reasonably
# popular domains instead of the entire long tail.
TRANCO_MAX_RANK = 1_000_000

TARGETS = {
    "benign_non_id": {
        "validation": 105,
        "test": 245
    },
    "benign_id": {
        "validation": 45,
        "test": 105
    },
    "phishing": {
        "validation": 90,
        "test": 210
    },
    "malware": {
        "validation": 60,
        "test": 140
    }
}

# Use the bundled Public Suffix List.
# Do not make network requests.
extractor = tldextract.TLDExtract(
    suffix_list_urls=(),
    cache_dir=None,
    include_psl_private_domains=True
)

stats = Counter()

CSV_FIELDS = [
    "sample_id",
    "url",
    "label",
    "threat_type",
    "category",
    "source",
    "domain_group",
    "source_timestamp",
    "source_status",
    "source_rank",
    "label_quality",
    "split"
]


# ==========================================
# 2. SNAPSHOT INTEGRITY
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


def verify_snapshots():

    with INSPECTION_FILE.open(
        encoding="utf-8"
    ) as file:

        inspection = json.load(file)

    if inspection.get("inspection_version") != 2:

        raise RuntimeError(
            "Dataset inspection V2 is required."
        )

    expected = {
        item["filename"]: item["sha256"]
        for item in inspection["datasets"]
        if item["status"] == "inspected"
    }

    hashes = {}

    for path in [
        TRANCO_FILE,
        PHISHTANK_FILE,
        URLHAUS_FILE
    ]:

        if not path.exists():

            raise FileNotFoundError(path.name)

        current_hash = sha256_file(path)

        if current_hash != expected.get(path.name):

            raise RuntimeError(
                f"Dataset hash mismatch: {path.name}"
            )

        hashes[path.name] = current_hash

        print("Verified:", path.name)

    return hashes


# ==========================================
# 3. HOSTNAME AND DOMAIN VALIDATION
# ==========================================

def normalize_hostname(hostname):

    if not hostname:
        return None

    hostname = hostname.lower().rstrip(".")

    try:

        return str(
            ipaddress.ip_address(hostname)
        )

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

    return hostname


def get_domain_group(hostname):

    hostname = normalize_hostname(hostname)

    if hostname is None:

        return None

    try:

        return str(
            ipaddress.ip_address(hostname)
        )

    except ValueError:

        pass

    result = extractor(hostname)

    if not result.domain or not result.suffix:

        return None

    return f"{result.domain}.{result.suffix}"


def parse_http_url(url):

    url = str(url).strip()

    if not url:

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

        if parsed.scheme.lower() not in {
            "http",
            "https"
        }:

            return None

        hostname = normalize_hostname(
            parsed.hostname
        )

        # Accessing port also validates its range.
        _ = parsed.port

        if not hostname:

            return None

        domain_group = get_domain_group(
            hostname
        )

        if not domain_group:

            return None

        return {
            "url": url,
            "hostname": hostname,
            "domain_group": domain_group
        }

    except (ValueError, UnicodeError):

        return None


# ==========================================
# 4. LOAD SCREENING EXCLUSIONS
# ==========================================

def load_screening_domains():

    if not SCREENING_FILE.exists():

        raise FileNotFoundError(
            "ph5_test_results.json is required "
            "for screening exclusions."
        )

    with SCREENING_FILE.open(
        encoding="utf-8"
    ) as file:

        data = json.load(file)

    excluded = set()

    for item in data["results"]:

        url = item["url"].strip()

        if "://" not in url:

            url = "https://" + url

        parsed = parse_http_url(url)

        if parsed:

            excluded.add(
                parsed["domain_group"]
            )

    return excluded


# ==========================================
# 5. CSV READING HELPERS
# ==========================================

def read_phishtank():

    with PHISHTANK_FILE.open(
        encoding="utf-8-sig",
        newline=""
    ) as file:

        reader = csv.DictReader(file)

        required = {
            "url",
            "verified",
            "online",
            "verification_time"
        }

        if not required.issubset(
            reader.fieldnames or []
        ):

            raise RuntimeError(
                "Unexpected PhishTank schema."
            )

        yield from reader


def read_urlhaus():

    header = None

    with URLHAUS_FILE.open(
        encoding="utf-8-sig",
        newline=""
    ) as file:

        reader = csv.reader(file)

        for row in reader:

            if not row:
                continue

            if row[0].lstrip().startswith("#"):

                candidate = [
                    value.strip().lstrip("#")
                    .strip().lower()
                    for value in row
                ]

                required = {
                    "url",
                    "url_status",
                    "dateadded",
                    "threat"
                }

                if required.issubset(candidate):

                    header = candidate

                continue

            if header is None:

                raise RuntimeError(
                    "URLhaus header not found."
                )

            if len(row) != len(header):

                stats["urlhaus_invalid_columns"] += 1

                continue

            yield dict(zip(header, row))


# ==========================================
# 6. STANDARDIZED SAMPLE
# ==========================================

def make_sample(
    url,
    label,
    threat_type,
    category,
    source,
    domain_group,
    timestamp="",
    status="",
    rank="",
    label_quality=""
):

    return {
        "url": url,
        "label": label,
        "threat_type": threat_type,
        "category": category,
        "source": source,
        "domain_group": domain_group,
        "source_timestamp": timestamp,
        "source_status": status,
        "source_rank": rank,
        "label_quality": label_quality
    }


# ==========================================
# 7. COLLECT THREAT DATA
# ==========================================

def collect_threats(screening_domains):

    phishing_groups = {}
    malware_groups = {}

    all_reported_threat_domains = set()

    print("\nReading PhishTank...")

    for record in read_phishtank():

        parsed = parse_http_url(
            record.get("url", "")
        )

        if not parsed:

            stats["phishtank_invalid_url"] += 1

            continue

        group = parsed["domain_group"]

        all_reported_threat_domains.add(group)

        if group in screening_domains:

            stats["phishtank_screening_excluded"] += 1

            continue

        verified = record.get(
            "verified", ""
        ).strip().lower()

        online = record.get(
            "online", ""
        ).strip().lower()

        if verified != "yes" or online != "yes":

            stats["phishtank_status_excluded"] += 1

            continue

        sample = make_sample(
            url=parsed["url"],
            label=1,
            threat_type="phishing",
            category="phishing",
            source="phishtank",
            domain_group=group,
            timestamp=record.get(
                "verification_time", ""
            ),
            status="verified_online",
            label_quality="provider_verified"
        )

        phishing_groups.setdefault(
            group, []
        ).append(sample)

    print("Reading URLhaus...")

    for record in read_urlhaus():

        parsed = parse_http_url(
            record.get("url", "")
        )

        if not parsed:

            stats["urlhaus_invalid_url"] += 1

            continue

        group = parsed["domain_group"]

        all_reported_threat_domains.add(group)

        if group in screening_domains:

            stats["urlhaus_screening_excluded"] += 1

            continue

        threat = record.get(
            "threat", ""
        ).strip().lower()

        status = record.get(
            "url_status", ""
        ).strip().lower()

        if threat != "malware_download":

            stats["urlhaus_threat_excluded"] += 1

            continue

        if status != "online":

            stats["urlhaus_offline_excluded"] += 1

            continue

        sample = make_sample(
            url=parsed["url"],
            label=1,
            threat_type="malware",
            category="malware",
            source="urlhaus",
            domain_group=group,
            timestamp=record.get(
                "dateadded", ""
            ),
            status="online",
            label_quality="provider_reported"
        )

        malware_groups.setdefault(
            group, []
        ).append(sample)

    # Exclude domains represented in both threat
    # categories to keep subgroup evaluation distinct.
    overlapping = (
        set(phishing_groups)
        & set(malware_groups)
    )

    for group in overlapping:

        del phishing_groups[group]
        del malware_groups[group]

    stats["cross_threat_domains_excluded"] = len(
        overlapping
    )

    return (
        phishing_groups,
        malware_groups,
        all_reported_threat_domains
    )


# ==========================================
# 8. SAMPLE THREAT DOMAINS
# ==========================================

def sample_threat_groups(groups, count):

    if len(groups) < count:

        raise RuntimeError(
            f"Insufficient unique threat domains: "
            f"required={count}, available={len(groups)}"
        )

    selected_groups = rng.sample(
        sorted(groups),
        count
    )

    selected = []

    for group in selected_groups:

        # Remove duplicate URL strings within the group.
        unique = {
            item["url"]: item
            for item in groups[group]
        }

        urls = sorted(unique)

        chosen_url = rng.choice(urls)

        selected.append(
            unique[chosen_url]
        )

    return selected


# ==========================================
# 9. COLLECT BENIGN CANDIDATES
# ==========================================

def collect_benign(
    screening_domains,
    reported_threat_domains
):

    excluded_domains = (
        screening_domains
        | reported_threat_domains
    )

    targets = {
        "benign_id": 150,
        "benign_non_id": 350
    }

    reservoirs = {
        "benign_id": [],
        "benign_non_id": []
    }

    seen_domains = set()

    eligible_counts = Counter()

    print("\nReading Tranco...")

    with TRANCO_FILE.open(
        encoding="utf-8-sig",
        newline=""
    ) as file:

        reader = csv.reader(file)

        for row in reader:

            if len(row) != 2:

                stats["tranco_invalid_columns"] += 1

                continue

            rank_text, domain = row

            try:

                rank = int(rank_text)

            except ValueError:

                stats["tranco_invalid_rank"] += 1

                continue

            if not 0 < rank <= TRANCO_MAX_RANK:

                continue

            hostname = normalize_hostname(
                domain.strip()
            )

            if not hostname:

                stats["tranco_invalid_hostname"] += 1

                continue

            try:

                ipaddress.ip_address(hostname)

                stats["tranco_ip_excluded"] += 1

                continue

            except ValueError:

                pass

            group = get_domain_group(hostname)

            if not group:

                stats["tranco_invalid_domain"] += 1

                continue

            if group in excluded_domains:

                stats["tranco_threat_or_screening_excluded"] += 1

                continue

            if group in seen_domains:

                stats["tranco_duplicate_domain"] += 1

                continue

            seen_domains.add(group)

            category = (
                "benign_id"
                if hostname.endswith(".id")
                else "benign_non_id"
            )

            eligible_counts[category] += 1

            sample = make_sample(
                url="https://" + hostname,
                label=0,
                threat_type="benign",
                category=category,
                source="tranco",
                domain_group=group,
                rank=rank,
                status="not_checked",
                label_quality="benign_candidate"
            )

            # Reservoir sampling: retain only the
            # requested number of samples in each group.
            reservoir = reservoirs[category]

            target = targets[category]

            if len(reservoir) < target:

                reservoir.append(sample)

            else:

                position = rng.randrange(
                    eligible_counts[category]
                )

                if position < target:

                    reservoir[position] = sample

    for category, target in targets.items():

        if len(reservoirs[category]) != target:

            raise RuntimeError(
                f"Insufficient benign candidates: "
                f"{category}, "
                f"required={target}, "
                f"available={len(reservoirs[category])}"
            )

    return reservoirs, dict(eligible_counts)


# ==========================================
# 10. VALIDATION AND TEST SPLIT
# ==========================================

def split_samples(samples_by_category):

    validation = []
    test = []

    for category, samples in (
        samples_by_category.items()
    ):

        samples = list(samples)

        rng.shuffle(samples)

        validation_count = TARGETS[
            category
        ]["validation"]

        test_count = TARGETS[
            category
        ]["test"]

        if len(samples) != (
            validation_count + test_count
        ):

            raise RuntimeError(
                f"Unexpected sample count: {category}"
            )

        validation.extend(
            samples[:validation_count]
        )

        test.extend(
            samples[validation_count:]
        )

    rng.shuffle(validation)
    rng.shuffle(test)

    for split_name, rows in [
        ("validation", validation),
        ("test", test)
    ]:

        for index, row in enumerate(
            rows, start=1
        ):

            row["split"] = split_name

            row["sample_id"] = (
                f"{split_name}_{index:04d}"
            )

    return validation, test


# ==========================================
# 11. DATASET INTEGRITY VALIDATION
# ==========================================

def validate_splits(
    validation,
    test,
    screening_domains
):

    all_rows = validation + test

    validation_domains = {
        item["domain_group"]
        for item in validation
    }

    test_domains = {
        item["domain_group"]
        for item in test
    }

    overlap = (
        validation_domains & test_domains
    )

    screening_overlap = (
        validation_domains
        | test_domains
    ) & screening_domains

    unique_urls = {
        item["url"]
        for item in all_rows
    }

    all_domains = {
        item["domain_group"]
        for item in all_rows
    }

    if len(validation) != 300:

        raise RuntimeError(
            "Invalid validation sample count."
        )

    if len(test) != 700:

        raise RuntimeError(
            "Invalid test sample count."
        )

    if overlap:

        raise RuntimeError(
            "Cross-split domain leakage detected."
        )

    if screening_overlap:

        raise RuntimeError(
            "Screening domain leakage detected."
        )

    if len(unique_urls) != len(all_rows):

        raise RuntimeError(
            "Duplicate URL detected."
        )

    if len(all_domains) != len(all_rows):

        raise RuntimeError(
            "Duplicate domain group detected."
        )

    for split_name, rows in [
        ("validation", validation),
        ("test", test)
    ]:

        counts = Counter(
            item["category"]
            for item in rows
        )

        expected = {
            category: target[split_name]
            for category, target in TARGETS.items()
        }

        if dict(counts) != expected:

            raise RuntimeError(
                f"Invalid category distribution: "
                f"{split_name}"
            )

    return {
        "cross_split_domain_overlap": len(overlap),
        "screening_domain_overlap": len(
            screening_overlap
        ),
        "duplicate_urls": (
            len(all_rows) - len(unique_urls)
        ),
        "duplicate_domain_groups": (
            len(all_rows) - len(all_domains)
        ),
        "unique_domain_groups": len(all_domains),
        "integrity_passed": True
    }


# ==========================================
# 12. WRITE OUTPUT
# ==========================================

def write_csv(path, rows):

    temporary = path.with_suffix(".tmp")

    with temporary.open(
        "w",
        encoding="utf-8",
        newline=""
    ) as file:

        writer = csv.DictWriter(
            file,
            fieldnames=CSV_FIELDS
        )

        writer.writeheader()
        writer.writerows(rows)

    temporary.replace(path)


def summarize(rows):

    return {
        "total_samples": len(rows),
        "labels": dict(
            Counter(
                item["label"]
                for item in rows
            )
        ),
        "categories": dict(
            Counter(
                item["category"]
                for item in rows
            )
        ),
        "sources": dict(
            Counter(
                item["source"]
                for item in rows
            )
        )
    }


# ==========================================
# 13. MAIN PIPELINE
# ==========================================

def main():

    print("\n========== DATASET PREPARATION ==========")

    # Prevent accidental replacement of an existing
    # held-out test set.
    if VALIDATION_FILE.exists() or TEST_FILE.exists():

        raise FileExistsError(
            "Processed dataset already exists. "
            "Archive existing outputs before rebuilding."
        )

    print("Random seed:", SEED)

    print("\n========== SNAPSHOT VALIDATION ==========")

    snapshot_hashes = verify_snapshots()

    screening_domains = load_screening_domains()

    print(
        "Screening domain exclusions:",
        len(screening_domains)
    )

    print("\n========== THREAT COLLECTION ==========")

    (
        phishing_groups,
        malware_groups,
        threat_domains
    ) = collect_threats(
        screening_domains
    )

    print(
        "Eligible phishing domains:",
        len(phishing_groups)
    )

    print(
        "Eligible malware domains:",
        len(malware_groups)
    )

    print(
        "Reported threat domain exclusions:",
        len(threat_domains)
    )

    phishing_samples = sample_threat_groups(
        phishing_groups,
        300
    )

    malware_samples = sample_threat_groups(
        malware_groups,
        200
    )

    print("\n========== BENIGN COLLECTION ==========")

    benign_samples, benign_counts = collect_benign(
        screening_domains,
        threat_domains
    )

    samples_by_category = {
        "benign_non_id": benign_samples[
            "benign_non_id"
        ],
        "benign_id": benign_samples[
            "benign_id"
        ],
        "phishing": phishing_samples,
        "malware": malware_samples
    }

    print("\n========== DATASET SPLITTING ==========")

    validation, test = split_samples(
        samples_by_category
    )

    integrity = validate_splits(
        validation,
        test,
        screening_domains
    )

    write_csv(
        VALIDATION_FILE,
        validation
    )

    write_csv(
        TEST_FILE,
        test
    )

    report = {
        "preparation_time": datetime.now(
            timezone.utc
        ).isoformat(),
        "random_seed": SEED,
        "tldextract_version": version(
            "tldextract"
        ),
        "tranco_max_rank": TRANCO_MAX_RANK,
        "snapshot_hashes": snapshot_hashes,
        "screening_reference_sha256": sha256_file(
            SCREENING_FILE
        ),
        "eligible_domains": {
            "phishing": len(phishing_groups),
            "malware": len(malware_groups),
            **benign_counts
        },
        "screening_domains_excluded": len(
            screening_domains
        ),
        "reported_threat_domains_excluded_from_benign": (
            len(threat_domains)
        ),
        "filtering_statistics": dict(stats),
        "validation": summarize(validation),
        "test": summarize(test),
        "integrity": integrity,
        "output_hashes": {
            "validation.csv": sha256_file(
                VALIDATION_FILE
            ),
            "test.csv": sha256_file(
                TEST_FILE
            )
        },
        "limitations": [
            "Tranco labels are benign candidates, "
            "not verified guarantees of safety.",
            "Threat labels reflect provider snapshots.",
            "Training dataset overlap is unknown.",
            "Benign samples use synthesized HTTPS "
            "root URLs.",
            "Domain-disjoint random split is used; "
            "temporal separation is not enforced.",
            "One URL per domain group is retained."
        ]
    }

    with REPORT_FILE.open(
        "w",
        encoding="utf-8"
    ) as file:

        json.dump(
            report,
            file,
            indent=4,
            ensure_ascii=False
        )

    print("\n========== PREPARATION SUMMARY ==========")

    print(
        "Validation samples:",
        len(validation)
    )

    print(
        "Test samples:",
        len(test)
    )

    print(
        "Total samples:",
        len(validation) + len(test)
    )

    print(
        "Domain overlap:",
        integrity["cross_split_domain_overlap"]
    )

    print(
        "Duplicate URLs:",
        integrity["duplicate_urls"]
    )

    print("Integrity validation: PASSED")

    print("\nFiles generated:")

    print(VALIDATION_FILE)
    print(TEST_FILE)
    print(REPORT_FILE)

    print("\n========== PREPARATION COMPLETED ==========")


if __name__ == "__main__":
    main()