import json

from app.services.risk_decision_service import (
    RiskDecisionService
)


TEST_URLS = [
    {
        "name": "Normal URL",
        "url": "https://example.com",
        "expected": "safe"
    },
    {
        "name": "Google Official Domain",
        "url": "https://www.google.com",
        "expected": "safe"
    },
    {
        "name": "BCA Official Domain",
        "url": "https://www.bca.co.id",
        "expected": "safe"
    },
    {
        "name": "Suspicious Synthetic URL",
        "url": "https://google-login.example.com",
        "expected": "careful"
    },
    {
        "name": "Google Phishing Simulation",
        "url": (
            "https://testsafebrowsing.appspot.com"
            "/s/phishing.html"
        ),
        "expected": "avoid"
    },
    {
        "name": "Invalid URL",
        "url": "invalid-url",
        "expected": None
    }
]


def main():

    print(
        "========== SECURA HYBRID DETECTION =========="
    )

    service = RiskDecisionService()

    ai_ready = service.initialize()

    print("AI Ready:", ai_ready)

    print("\nService Status:")

    print(
        json.dumps(
            service.status(),
            indent=4
        )
    )

    passed = 0

    for test in TEST_URLS:

        print(
            f"\n========== {test['name'].upper()} =========="
        )

        print("URL:", test["url"])

        result = service.analyze(test["url"])

        print(
            json.dumps(
                result,
                indent=4
            )
        )

        actual_status = result["status"]

        expected_status = test["expected"]

        test_passed = (
            actual_status == expected_status
            and result["success"]
            == (expected_status is not None)
        )

        print("Expected:", expected_status)

        print("Actual:", actual_status)

        print(
            "Test Result:",
            "PASSED" if test_passed else "FAILED"
        )

        passed += int(test_passed)

    print("\n========== TEST SUMMARY ==========")

    print("Total tests:", len(TEST_URLS))

    print("Passed tests:", passed)

    print(
        "Failed tests:",
        len(TEST_URLS) - passed
    )

    print("========== TEST COMPLETED ==========")


if __name__ == "__main__":
    main()