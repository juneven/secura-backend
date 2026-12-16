import csv
import json
import random
import hashlib
import ipaddress

from pathlib import Path
from collections import Counter, defaultdict
from datetime import datetime, timezone

from evaluation.inspect_datasets_v3 import (
    analyze_hostname,
    analyze_url,
    find_csv_header,
    sha256_file,
    load_previous_domains
)

from evaluation.prepare_dataset import (
    load_screening_domains
)


# ==========================================
# 1. CONFIGURATION
# ==========================================

BASE_DIR = Path(__file__).resolve().parents[1]

RAW_DIR = BASE_DIR / "datasets" / "raw"
PROCESSED_DIR = BASE_DIR / "datasets" / "processed"
REPORT_DIR = BASE_DIR / "reports"

INSPECTION_FILE = (
    REPORT_DIR / "dataset_inspection_v3.json"
)

REPORT_FILE = (
    REPORT_DIR / "dataset_preparation_v3.json"
)

OUTPUT_FILES = {
    "train": PROCESSED_DIR / "train_v3.csv",
    "validation": PROCESSED_DIR / "validation_v3.csv",
    "test": PROCESSED_DIR / "test_v3.csv"
}

SOURCE_FILES = {
    "tranco": RAW_DIR / "tranco.csv",
    "umbrella": RAW_DIR / "umbrella.csv",
    "phishtank": RAW_DIR / "phishtank.csv",
    "urlhaus": RAW_DIR / "urlhaus.csv"
}

SEED = 42

RNG = random.Random(SEED)

TRANCO_MAX_RANK = 1_000_000

MAX_URL_LENGTH = 8192

FIELDNAMES = [
    "sample_id",
    "url",
    "hostname",
    "domain_group",
    "hostname_type",
    "label",
    "category",
    "source",
    "source_status",
    "label_quality",
    "source_rank",
    "observation_time",
    "split"
]

SMOKE_TEST_DOMAINS = {
    "google.com",
    "bca.co.id",
    "github.com",
    "microsoft.com",
    "apple.com",
    "wikipedia.org",
    "tokopedia.com",
    "bankmandiri.co.id",
    "bri.co.id",
    "komdigi.go.id",
    "example.com"
}


# ==========================================
# 2. SAMPLING TARGETS
# ==========================================

TARGETS = {
    "train": {
        "benign": {
            "root_domain": 4000,
            "www_only": 2000,
            "other_subdomain": 1800,
            "www_with_other_subdomain": 200
        },
        "phishing": {
            "root_domain": 5000,
            "www_only": 300,
            "other_subdomain": 1650,
            "www_with_other_subdomain": 40,
            "ip_address": 10
        },
        "malware": {
            "root_domain": 350,
            "www_only": 15,
            "other_subdomain": 85,
            "ip_address": 550
        }
    },

    "validation": {
        "benign": {
            "root_domain": 200,
            "www_only": 150,
            "other_subdomain": 130,
            "www_with_other_subdomain": 20
        },
        "phishing": {
            "root_domain": 280,
            "www_only": 40,
            "other_subdomain": 75,
            "www_with_other_subdomain": 5
        },
        "malware": {
            "root_domain": 30,
            "www_only": 5,
            "other_subdomain": 10,
            "ip_address": 55
        }
    },

    "test": {
        "benign": {
            "root_domain": 400,
            "www_only": 300,
            "other_subdomain": 260,
            "www_with_other_subdomain": 40
        },
        "phishing": {
            "root_domain": 560,
            "www_only": 80,
            "other_subdomain": 150,
            "www_with_other_subdomain": 10
        },
        "malware": {
            "root_domain": 60,
            "www_only": 10,
            "other_subdomain": 20,
            "ip_address": 110
        }
    }
}


# ==========================================
# 3. DATASET INTEGRITY
# ==========================================

def verify_sources():

    with INSPECTION_FILE.open(
        encoding="utf-8"
    ) as file:

        inspection = json.load(file)

    source_hashes = {}

    for name, path in SOURCE_FILES.items():

        if not path.is_file():

            raise FileNotFoundError(path)

        expected = inspection[
            "datasets"
        ][name]["sha256"]

        actual = sha256_file(path)

        if actual != expected:

            raise RuntimeError(
                f"Dataset hash mismatch: {name}"
            )

        source_hashes[name] = actual

    return inspection, source_hashes


def verify_previous_datasets(
    previous,
    inspection
):

    for filename, information in previous.items():

        expected = inspection[
            "previous_datasets"
        ][filename]["sha256"]

        if information["sha256"] != expected:

            raise RuntimeError(
                f"Previous dataset changed: {filename}"
            )


def create_exclusion_groups(previous):

    old_evaluation = (
        previous["validation.csv"]["groups"]
        | previous["test.csv"]["groups"]
    )

    all_previous = set()

    for information in previous.values():

        all_previous.update(
            information["groups"]
        )

    screening = set(
        load_screening_domains()
    )

    if not screening:

        raise RuntimeError(
            "Previous screening domains unavailable."
        )

    fixed_exclusions = (
        screening
        | SMOKE_TEST_DOMAINS
    )

    return {
        "training": (
            old_evaluation
            | fixed_exclusions
        ),
        "evaluation": (
            all_previous
            | fixed_exclusions
        )
    }


# ==========================================
# 4. URL AND SAMPLE VALIDATION
# ==========================================

def valid_information(information):

    if information is None:

        return False

    if information["hostname_type"] == "unknown_suffix":

        return False

    hostname = information["hostname"]

    if information["hostname_type"] == "ip_address":

        try:

            address = ipaddress.ip_address(
                hostname
            )

            if not address.is_global:

                return False

        except ValueError:

            return False

    return True


def valid_url_information(url):

    if not isinstance(url, str):

        return None

    if len(url) > MAX_URL_LENGTH:

        return None

    information = analyze_url(url)

    if not valid_information(information):

        return None

    return information


def create_sample(
    information,
    url,
    source,
    category,
    status,
    quality,
    rank="",
    observation_time=""
):

    label = (
        0 if category == "benign"
        else 1
    )

    return {
        "sample_id": "",
        "url": url,
        "hostname": information["hostname"],
        "domain_group": information["domain_group"],
        "hostname_type": information["hostname_type"],
        "label": label,
        "category": category,
        "source": source,
        "source_status": status,
        "label_quality": quality,
        "source_rank": rank,
        "observation_time": observation_time,
        "split": ""
    }


# ==========================================
# 5. PHISHTANK COLLECTION
# ==========================================

def load_phishing():

    samples = []

    seen_urls = set()

    reported_groups = set()

    path = SOURCE_FILES["phishtank"]

    with path.open(
        encoding="utf-8-sig",
        newline=""
    ) as file:

        fields = find_csv_header(file)

        reader = csv.DictReader(
            file,
            fieldnames=fields
        )

        for row in reader:

            verified = (
                row.get("verified") or ""
            ).strip().lower()

            online = (
                row.get("online") or ""
            ).strip().lower()

            if verified != "yes":

                continue

            url = (
                row.get("url") or ""
            ).strip()

            information = valid_url_information(
                url
            )

            if information is None:

                continue

            reported_groups.add(
                information["domain_group"]
            )

            if online != "yes":

                continue

            if url in seen_urls:

                continue

            seen_urls.add(url)

            samples.append(
                create_sample(
                    information=information,
                    url=url,
                    source="phishtank",
                    category="phishing",
                    status="online",
                    quality="verified_phishing",
                    observation_time=(
                        row.get("verification_time")
                        or row.get("submission_time")
                        or ""
                    )
                )
            )

    return samples, reported_groups


# ==========================================
# 6. URLHAUS COLLECTION
# ==========================================

def load_malware():

    samples = []

    seen_urls = set()

    reported_groups = set()

    path = SOURCE_FILES["urlhaus"]

    with path.open(
        encoding="utf-8-sig",
        newline=""
    ) as file:

        fields = find_csv_header(file)

        reader = csv.DictReader(
            file,
            fieldnames=fields
        )

        for row in reader:

            threat = (
                row.get("threat") or ""
            ).strip().lower()

            status = (
                row.get("url_status") or ""
            ).strip().lower()

            if threat != "malware_download":

                continue

            url = (
                row.get("url") or ""
            ).strip()

            information = valid_url_information(
                url
            )

            if information is None:

                continue

            reported_groups.add(
                information["domain_group"]
            )

            if status not in {
                "online",
                "offline"
            }:

                continue

            if url in seen_urls:

                continue

            seen_urls.add(url)

            quality = (
                "reported_online_malware"
                if status == "online"
                else "historical_malware"
            )

            samples.append(
                create_sample(
                    information=information,
                    url=url,
                    source="urlhaus",
                    category="malware",
                    status=status,
                    quality=quality,
                    observation_time=(
                        row.get("dateadded") or ""
                    )
                )
            )

    return samples, reported_groups


# ==========================================
# 7. MALICIOUS HOSTNAME DEDUPLICATION
# ==========================================

def deduplicate_hostnames(samples):

    selected = {}

    for sample in samples:

        hostname = sample["hostname"]

        current = selected.get(hostname)

        if current is None:

            selected[hostname] = sample

        elif (
            current["source_status"] == "offline"
            and sample["source_status"] == "online"
        ):

            selected[hostname] = sample

    return list(selected.values())


def resolve_malicious_overlap(
    phishing,
    malware
):

    phishing_groups = {
        row["domain_group"]
        for row in phishing
    }

    malware_groups = {
        row["domain_group"]
        for row in malware
    }

    overlap = (
        phishing_groups
        & malware_groups
    )

    # Resolve category ambiguity conservatively.
    # Both categories have binary label 1.
    phishing = [
        row for row in phishing
        if row["domain_group"] not in overlap
    ]

    malware = [
        row for row in malware
        if row["domain_group"] not in overlap
    ]

    return phishing, malware, len(overlap)


# ==========================================
# 8. BENIGN CANDIDATE COLLECTION
# ==========================================

def load_benign(blocked_groups):

    pools = defaultdict(list)

    seen_hostnames = set()

    source_counts = Counter()

    for source in [
        "umbrella",
        "tranco"
    ]:

        path = SOURCE_FILES[source]

        with path.open(
            encoding="utf-8-sig",
            newline=""
        ) as file:

            reader = csv.reader(file)

            for row in reader:

                if len(row) < 2:

                    continue

                rank_text = row[0].strip()

                if not rank_text.isdigit():

                    continue

                rank = int(rank_text)

                if rank < 1:

                    continue

                if (
                    source == "tranco"
                    and rank > TRANCO_MAX_RANK
                ):

                    continue

                information = analyze_hostname(
                    row[1]
                )

                if not valid_information(
                    information
                ):

                    continue

                hostname = information["hostname"]

                group = information["domain_group"]

                hostname_type = information[
                    "hostname_type"
                ]

                if hostname_type == "ip_address":

                    continue

                if group in blocked_groups:

                    continue

                if hostname in seen_hostnames:

                    continue

                seen_hostnames.add(hostname)

                # Store compact candidate metadata.
                pools[hostname_type].append((
                    hostname,
                    group,
                    source,
                    rank
                ))

                source_counts[source] += 1

    return pools, dict(source_counts)


# ==========================================
# 9. BENIGN POOL SAMPLING
# ==========================================

def select_benign_type(
    candidates,
    hostname_type,
    target,
    excluded_groups,
    used_groups
):

    selected = []

    for candidate in candidates:

        (
            hostname,
            group,
            source,
            rank
        ) = candidate

        if group in excluded_groups:

            continue

        if group in used_groups:

            continue

        information = {
            "hostname": hostname,
            "domain_group": group,
            "hostname_type": hostname_type
        }

        sample = create_sample(
            information=information,
            url="https://" + hostname,
            source=source,
            category="benign",
            status="popularity_list_candidate",
            quality="unverified_benign_candidate",
            rank=rank
        )

        selected.append(sample)

        used_groups.add(group)

        if len(selected) >= target:

            break

    return selected


# ==========================================
# 10. MALICIOUS POOL SAMPLING
# ==========================================

def group_by_hostname_type(samples):

    pools = defaultdict(list)

    for row in samples:

        pools[row["hostname_type"]].append(
            row
        )

    for rows in pools.values():

        rows.sort(
            key=lambda row: (
                row["domain_group"],
                row["hostname"],
                row["url"]
            )
        )

        RNG.shuffle(rows)

    return pools


def select_malicious_type(
    candidates,
    target,
    excluded_groups,
    used_groups
):

    selected = []

    for candidate in candidates:

        group = candidate["domain_group"]

        if group in excluded_groups:

            continue

        if group in used_groups:

            continue

        selected.append(
            dict(candidate)
        )

        used_groups.add(group)

        if len(selected) >= target:

            break

    return selected


# ==========================================
# 11. CLASS BALANCING
# ==========================================

def proportional_reduce(
    samples,
    target
):

    if len(samples) <= target:

        return samples

    buckets = defaultdict(list)

    for row in samples:

        key = (
            row["category"],
            row["hostname_type"]
        )

        buckets[key].append(row)

    allocations = {}

    remainders = []

    total = len(samples)

    for key, rows in buckets.items():

        exact = (
            target * len(rows) / total
        )

        allocations[key] = int(exact)

        remainders.append((
            exact - int(exact),
            key
        ))

    remaining = (
        target - sum(allocations.values())
    )

    remainders.sort(reverse=True)

    for _, key in remainders[:remaining]:

        allocations[key] += 1

    selected = []

    for key, rows in buckets.items():

        count = allocations[key]

        selected.extend(
            RNG.sample(rows, count)
        )

    return selected


# ==========================================
# 12. DATASET SPLIT CONSTRUCTION
# ==========================================

def prepare_split(
    split,
    benign_pools,
    malicious_pools,
    exclusions,
    used_groups
):

    print("\nPreparing:", split)

    split_targets = TARGETS[split]

    excluded_groups = (
        exclusions["training"]
        if split == "train"
        else exclusions["evaluation"]
    )

    selected = []

    shortages = []

    # Reserve the rarer hostname categories first.
    order = [
        "www_with_other_subdomain",
        "www_only",
        "other_subdomain",
        "root_domain",
        "ip_address"
    ]

    for category in [
        "phishing",
        "malware",
        "benign"
    ]:

        targets = split_targets[category]

        for hostname_type in order:

            target = targets.get(
                hostname_type,
                0
            )

            if not target:

                continue

            if category == "benign":

                candidates = benign_pools.get(
                    hostname_type,
                    []
                )

                samples = select_benign_type(
                    candidates,
                    hostname_type,
                    target,
                    excluded_groups,
                    used_groups
                )

            else:

                candidates = malicious_pools[
                    category
                ].get(
                    hostname_type,
                    []
                )

                samples = select_malicious_type(
                    candidates,
                    target,
                    excluded_groups,
                    used_groups
                )

            selected.extend(samples)

            print(
                f"  {category:<10}"
                f"{hostname_type:<28}"
                f"{len(samples):>6}/{target}"
            )

            if len(samples) < target:

                shortages.append({
                    "category": category,
                    "hostname_type": hostname_type,
                    "target": target,
                    "actual": len(samples)
                })

    benign = [
        row for row in selected
        if row["label"] == 0
    ]

    malicious = [
        row for row in selected
        if row["label"] == 1
    ]

    balanced_size = min(
        len(benign),
        len(malicious)
    )

    if balanced_size == 0:

        raise RuntimeError(
            f"Empty class in split: {split}"
        )

    benign = proportional_reduce(
        benign,
        balanced_size
    )

    malicious = proportional_reduce(
        malicious,
        balanced_size
    )

    final_samples = (
        benign + malicious
    )

    RNG.shuffle(final_samples)

    for index, row in enumerate(
        final_samples,
        start=1
    ):

        row["split"] = split

        row["sample_id"] = (
            f"v3_{split}_{index:06d}"
        )

    # Reserved groups are intentionally not released.
    # This prevents later splits from reusing them.

    return final_samples, shortages


# ==========================================
# 13. SPLIT SUMMARY
# ==========================================

def summarize_split(samples):

    categories = Counter()

    labels = Counter()

    sources = Counter()

    statuses = Counter()

    qualities = Counter()

    hostname_distribution = defaultdict(
        Counter
    )

    indonesia = Counter()

    for row in samples:

        category = row["category"]

        categories[category] += 1

        labels[str(row["label"])] += 1

        sources[row["source"]] += 1

        statuses[row["source_status"]] += 1

        qualities[row["label_quality"]] += 1

        hostname_distribution[
            category
        ][row["hostname_type"]] += 1

        if row["domain_group"].endswith(".id"):

            indonesia[category] += 1

    return {
        "total_samples": len(samples),

        "labels": dict(labels),

        "categories": dict(categories),

        "sources": dict(sources),

        "source_status": dict(statuses),

        "label_quality": dict(qualities),

        "hostname_distribution": {
            key: dict(value)
            for key, value
            in hostname_distribution.items()
        },

        "indonesian_samples": dict(
            indonesia
        ),

        "unique_hostnames": len({
            row["hostname"]
            for row in samples
        }),

        "unique_domain_groups": len({
            row["domain_group"]
            for row in samples
        })
    }


# ==========================================
# 14. FINAL INTEGRITY VALIDATION
# ==========================================

def validate_datasets(
    datasets,
    exclusions,
    blocked_benign_groups
):

    groups = {}

    all_urls = set()

    all_hostnames = set()

    all_sample_ids = set()

    for split, samples in datasets.items():

        excluded = (
            exclusions["training"]
            if split == "train"
            else exclusions["evaluation"]
        )

        groups[split] = set()

        labels = Counter()

        for row in samples:

            group = row["domain_group"]

            if row["split"] != split:

                raise RuntimeError(
                    "Incorrect split assignment."
                )

            if group in excluded:

                raise RuntimeError(
                    "Excluded domain detected."
                )

            if group in groups[split]:

                raise RuntimeError(
                    "Duplicate domain group."
                )

            if row["url"] in all_urls:

                raise RuntimeError(
                    "Duplicate URL detected."
                )

            if row["hostname"] in all_hostnames:

                raise RuntimeError(
                    "Duplicate hostname detected."
                )

            if row["sample_id"] in all_sample_ids:

                raise RuntimeError(
                    "Duplicate sample ID."
                )

            if (
                row["label"] == 0
                and group in blocked_benign_groups
            ):

                raise RuntimeError(
                    "Benign-malicious label conflict."
                )

            expected_label = (
                0 if row["category"] == "benign"
                else 1
            )

            if row["label"] != expected_label:

                raise RuntimeError(
                    "Category-label mismatch."
                )

            information = valid_url_information(
                row["url"]
            )

            if information is None:

                raise RuntimeError(
                    "Invalid output URL."
                )

            for field in [
                "hostname",
                "domain_group",
                "hostname_type"
            ]:

                if information[field] != row[field]:

                    raise RuntimeError(
                        "Hostname metadata mismatch."
                    )

            groups[split].add(group)

            all_urls.add(row["url"])

            all_hostnames.add(row["hostname"])

            all_sample_ids.add(row["sample_id"])

            labels[row["label"]] += 1

        if (
            labels[0] == 0
            or labels[0] != labels[1]
        ):

            raise RuntimeError(
                f"Unbalanced split: {split}"
            )

    overlaps = {
        "train_validation_overlap": len(
            groups["train"]
            & groups["validation"]
        ),

        "train_test_overlap": len(
            groups["train"]
            & groups["test"]
        ),

        "validation_test_overlap": len(
            groups["validation"]
            & groups["test"]
        )
    }

    if any(overlaps.values()):

        raise RuntimeError(
            "Cross-split domain leakage."
        )

    return {
        **overlaps,

        "duplicate_urls": 0,

        "duplicate_hostnames": 0,

        "duplicate_sample_ids": 0,

        "benign_malicious_conflicts": 0,

        "total_unique_domain_groups": len(
            groups["train"]
            | groups["validation"]
            | groups["test"]
        ),

        "integrity_passed": True
    }


# ==========================================
# 15. OUTPUT WRITING
# ==========================================

def write_dataset(path, samples):

    temporary = path.with_suffix(".tmp")

    with temporary.open(
        "w",
        encoding="utf-8",
        newline=""
    ) as file:

        writer = csv.DictWriter(
            file,
            fieldnames=FIELDNAMES
        )

        writer.writeheader()

        writer.writerows(samples)

    temporary.replace(path)


def write_report(report):

    temporary = REPORT_FILE.with_suffix(".tmp")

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

    temporary.replace(REPORT_FILE)


# ==========================================
# 16. MAIN PIPELINE
# ==========================================

def main():

    print(
        "\n========== SECURA DATASET PREPARATION V3 =========="
    )

    RNG.seed(SEED)

    if REPORT_FILE.exists() or any(
        path.exists()
        for path in OUTPUT_FILES.values()
    ):

        raise FileExistsError(
            "V3 outputs already exist. "
            "Inspect existing outputs before regenerating."
        )

    print("\nVerifying raw datasets...")

    inspection, source_hashes = verify_sources()

    print("Raw dataset integrity: PASSED")

    print("\nLoading previous domain groups...")

    previous = load_previous_domains()

    verify_previous_datasets(
        previous,
        inspection
    )

    exclusions = create_exclusion_groups(
        previous
    )

    print("Previous dataset integrity: PASSED")

    print("\nLoading PhishTank...")

    phishing, phishing_groups = load_phishing()

    print("\nLoading URLhaus...")

    malware, malware_groups = load_malware()

    blocked_benign_groups = (
        phishing_groups
        | malware_groups
    )

    phishing = deduplicate_hostnames(
        phishing
    )

    malware = deduplicate_hostnames(
        malware
    )

    (
        phishing,
        malware,
        malicious_overlap
    ) = resolve_malicious_overlap(
        phishing,
        malware
    )

    print(
        "Unique phishing hostnames:",
        len(phishing)
    )

    print(
        "Unique malware hostnames:",
        len(malware)
    )

    print(
        "Excluded cross-category domains:",
        malicious_overlap
    )

    print("\nLoading benign candidates...")

    blocked_groups = (
        blocked_benign_groups
        | exclusions["training"]
    )

    benign_pools, benign_source_counts = (
        load_benign(blocked_groups)
    )

    for candidates in benign_pools.values():

        RNG.shuffle(candidates)

    malicious_pools = {
        "phishing": group_by_hostname_type(
            phishing
        ),
        "malware": group_by_hostname_type(
            malware
        )
    }

    used_groups = set()

    datasets = {}

    shortages = {}

    # Reserve independent evaluation domains first.
    for split in [
        "test",
        "validation",
        "train"
    ]:

        samples, split_shortages = prepare_split(
            split,
            benign_pools,
            malicious_pools,
            exclusions,
            used_groups
        )

        datasets[split] = samples

        shortages[split] = split_shortages

    print("\nValidating dataset integrity...")

    integrity = validate_datasets(
        datasets,
        exclusions,
        blocked_benign_groups
    )

    # Recheck original files before writing outputs.
    for source, path in SOURCE_FILES.items():

        if sha256_file(path) != source_hashes[source]:

            raise RuntimeError(
                f"Source dataset changed: {source}"
            )

    for filename, information in previous.items():

        path = PROCESSED_DIR / filename

        if sha256_file(path) != information["sha256"]:

            raise RuntimeError(
                f"Previous dataset changed: {filename}"
            )

    summaries = {
        split: summarize_split(samples)
        for split, samples in datasets.items()
    }

    PROCESSED_DIR.mkdir(
        parents=True,
        exist_ok=True
    )

    REPORT_DIR.mkdir(
        parents=True,
        exist_ok=True
    )

    output_hashes = {}

    for split, path in OUTPUT_FILES.items():

        write_dataset(
            path,
            datasets[split]
        )

        output_hashes[path.name] = (
            sha256_file(path)
        )

    report = {
        "preparation_time": datetime.now(
            timezone.utc
        ).isoformat(),

        "dataset_version": "3.0.0",

        "random_seed": SEED,

        "sources": list(
            SOURCE_FILES.keys()
        ),

        "source_hashes": source_hashes,

        "tranco_max_rank": TRANCO_MAX_RANK,

        "sampling_targets": TARGETS,

        "actual_datasets": summaries,

        "sampling_shortages_before_balancing": (
            shortages
        ),

        "benign_candidate_source_counts": (
            benign_source_counts
        ),

        "excluded_malicious_cross_category_domains": (
            malicious_overlap
        ),

        "blocked_benign_domain_groups": len(
            blocked_benign_groups
        ),

        "training_exclusion_count": len(
            exclusions["training"]
        ),

        "evaluation_exclusion_count": len(
            exclusions["evaluation"]
        ),

        "integrity": integrity,

        "output_hashes": output_hashes,

        "synthetic_hostname_augmentation": False,

        "original_datasets_modified": False,

        "previous_test_predictions_performed": False,

        "training_performed": False,

        "target_websites_visited": False,

        "approved_for_production": False,

        "limitations": [
            "Popularity list hostnames are unverified benign candidates.",
            "Benign URLs use constructed HTTPS roots from observed hostnames.",
            "URLhaus offline entries represent historical malware reports.",
            "Domain-disjoint evaluation is not temporally independent.",
            "No benign IP-address candidates are available.",
            "Source-specific sampling bias may remain.",
            "Sampling quotas are maximum targets, not guaranteed counts.",
            "Commercial-use permissions require manual review."
        ]
    }

    write_report(report)

    print(
        "\n========== FINAL DATASET SUMMARY =========="
    )

    for split, summary in summaries.items():

        print("\nSplit:", split)

        print(
            "Total samples:",
            summary["total_samples"]
        )

        print(
            "Labels:",
            summary["labels"]
        )

        print(
            "Categories:",
            summary["categories"]
        )

        print(
            "Hostname distribution:",
            summary["hostname_distribution"]
        )

        print(
            "Source status:",
            summary["source_status"]
        )

    print("\nIntegrity:", integrity)

    print("\nOutput hashes:", output_hashes)

    print("\nSynthetic augmentation: NO")

    print("Original datasets modified: NO")

    print("Model training performed: NO")

    print("Report saved:", REPORT_FILE)

    print(
        "========== PREPARATION COMPLETED =========="
    )


if __name__ == "__main__":
    main()