"""Scrape Microsoft Defender Security Intelligence release notes.

Outputs:
    - CSV with columns: Version, ReleasedOn

Environment / connection:
    - Requires a running Playwright-compatible Chromium instance exposed via
      WebSocket. The endpoint can be configured via the PLAYWRIGHT_WS_ENDPOINT
      environment variable or the --ws-endpoint CLI argument.
"""

import argparse
import csv
import os
from pathlib import Path

from playwright.sync_api import TimeoutError as PlaywrightTimeoutError
from playwright.sync_api import sync_playwright

# output locations
OUTPUT_CSV = Path("antimalware_definitions.csv")
DEFAULT_COUNT = 200  # default number of versions to scrape
DEFAULT_WS_ENDPOINT = "ws://127.0.0.1:3001/"


def main(
    count: int = DEFAULT_COUNT, offset: int = 0, ws_endpoint: str | None = None
) -> None:
    """Scrape the latest `count` versions of Defender release notes.

    Supports chunked scraping via `offset`, so you can run, e.g.:
        -n 100 --offset 0
        -n 100 --offset 100
    to fetch 200 versions in two passes.

    The browser WebSocket endpoint is resolved in this order:
        1) Explicit ws_endpoint argument (from --ws-endpoint)
        2) PLAYWRIGHT_WS_ENDPOINT environment variable
        3) DEFAULT_WS_ENDPOINT constant
    """
    effective_ws_endpoint = (
        ws_endpoint or os.getenv("PLAYWRIGHT_WS_ENDPOINT") or DEFAULT_WS_ENDPOINT
    )
    with sync_playwright() as p:
        browser = p.chromium.connect(effective_ws_endpoint)
        page = browser.new_page()

        # 1) navigate
        page.goto(
            "https://www.microsoft.com/en-us/wdsi/definitions/antimalware-definition-release-notes",
            wait_until="networkidle",
        )

        # 2) wait for dropdown input and option list to be present
        combo_input = page.locator("input#comboVersion")
        combo_input.wait_for()
        options = page.locator("#comboVersionList span[role=option]")
        option_count = options.count()

        # clamp offset and count to available options
        if offset >= option_count:
            print(
                f"Offset {offset} is beyond available options ({option_count}); nothing to scrape."
            )
            browser.close()
            return

        target_count = max(1, min(count, option_count - offset))

        # 3) write CSV
        # - if offset == 0: start a new file and write header
        # - if offset > 0: append to existing file without header
        file_mode = "w" if offset == 0 else "a"
        with OUTPUT_CSV.open(file_mode, newline="", encoding="utf-8") as csv_file:
            writer = csv.writer(csv_file)

            if offset == 0:
                writer.writerow(["Version", "ReleasedOn"])

            last_version = None
            last_released_on = None

            for index in range(offset, offset + target_count):
                option = options.nth(index)
                version_id = (
                    option.get_attribute("versionid") or option.inner_text().strip()
                )

                # Try up to three times to select the version and wait for the page to update.
                success = False
                for attempt in range(3):
                    # Trigger the site's own selection logic via DOM click in page JS
                    option.evaluate("el => el.click()")

                    try:
                        # Wait until the combo value matches this version and a release date is present
                        page.wait_for_function(
                            "expected => {\n"
                            "  const input = document.getElementById('comboVersion');\n"
                            "  const p = document.querySelector('p[id^=releaseDate_]');\n"
                            "  if (!input || !p) return false;\n"
                            "  return input.value.trim() === expected && p.textContent.trim().length > 0;\n"
                            "}",
                            arg=version_id,
                            timeout=30000,
                        )
                        success = True
                        break
                    except PlaywrightTimeoutError:
                        if attempt < 2:
                            print(
                                f"Timeout waiting for version {version_id} at index {index}, retrying ({attempt + 2}/3)..."
                            )
                        else:
                            print(
                                f"Skipping version {version_id} at index {index} after repeated timeouts."
                            )

                if not success:
                    continue

                version_value = combo_input.input_value().strip()
                released_on_text = page.locator("p[id^=releaseDate_]").inner_text()

                # write a single row per version
                writer.writerow([version_value, released_on_text])
                last_version = version_value  # noqa: F841
                last_released_on = released_on_text  # noqa: F841

        print(
            f"Saved to: {OUTPUT_CSV} for {target_count} versions starting at offset {offset}"
        )

        browser.close()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(
        description=(
            "Scrape Microsoft Defender Security Intelligence release notes "
            "(version and release date only)."
        )
    )
    parser.add_argument(
        "-n",
        "--count",
        type=int,
        default=DEFAULT_COUNT,
        help="Number of latest versions to scrape (default: 200)",
    )
    parser.add_argument(
        "--offset",
        type=int,
        default=0,
        help=(
            "Starting index (0-based) into the version list for chunked scraping. "
            "Use with --count for robust multi-pass runs."
        ),
    )
    parser.add_argument(
        "--ws-endpoint",
        type=str,
        default=None,
        help=(
            "Playwright browser WebSocket endpoint. If not provided, "
            "PLAYWRIGHT_WS_ENDPOINT is used, falling back to "
            f"{DEFAULT_WS_ENDPOINT}."
        ),
    )

    args = parser.parse_args()
    main(args.count, args.offset, args.ws_endpoint)
