"""Capture the documentation screenshots from a running MasterBlaster filled by seed.py (fictional data only).

Run by dev/screenshots/run.sh in Microsoft's Playwright image. Environment: SHOTS_URL (the app, plain HTTP on the
throwaway network), SHOTS_EMAIL / SHOTS_PASSWORD (the seeded SOC admin), SHOTS_OUT (folder for the PNGs).
"""
from __future__ import annotations

import os
import re
from pathlib import Path

from playwright.sync_api import Page, sync_playwright

URL = os.environ["SHOTS_URL"].rstrip("/")
OUT = Path(os.environ.get("SHOTS_OUT", "/out"))
VIEW = {"width": 1440, "height": 900}


def shot(page: Page, name: str, *, full: bool = False, clip: dict | None = None) -> None:
    page.wait_for_load_state("networkidle")
    page.screenshot(path=str(OUT / f"{name}.png"), full_page=full, clip=clip)
    print("captured", name)


def customer_url(page: Page) -> str:
    page.goto(f"{URL}/")
    link = page.locator("a[href^='/customers/']", has_text="Contoso").first
    return URL + re.sub(r"\?.*$", "", link.get_attribute("href"))


def entity_url(page: Page, base: str, tab: str, name: str) -> str:
    page.goto(f"{base}?tab={tab}&view=all&q={name}")
    return URL + page.locator(f"a[href^='/entities/{tab}/']", has_text=name).first.get_attribute("href")


def main() -> None:
    OUT.mkdir(parents=True, exist_ok=True)
    with sync_playwright() as p:
        browser = p.chromium.launch()
        page = browser.new_page(viewport=VIEW, device_scale_factor=1)
        page.goto(f"{URL}/login")
        page.fill("#email", os.environ["SHOTS_EMAIL"])
        page.fill("#password", os.environ["SHOTS_PASSWORD"])
        page.click("form[action='/login'] button")
        page.wait_for_url(re.compile(r"^(?!.*/login).*$"))

        page.goto(f"{URL}/")
        shot(page, "customers")
        base = customer_url(page)

        page.goto(base)
        shot(page, "overview", full=True)
        page.goto(f"{base}?tab=host")
        shot(page, "hosts-needs-attention")
        page.goto(f"{base}?tab=rules")
        shot(page, "expected-access")
        page.goto(f"{base}?tab=context")
        shot(page, "time-bound-context")
        page.goto(f"{base}?tab=posture")
        shot(page, "posture-changes")

        page.goto(entity_url(page, base, "host", "dc-01"))
        shot(page, "host-page", full=True)
        page.locator("[data-open='labels']").first.click()
        page.wait_for_selector("dialog#labels[open]")
        shot(page, "labels-sheet")
        page.keyboard.press("Escape")

        page.goto(entity_url(page, base, "identity", "admin_bob"))
        shot(page, "identity-page", full=True)

        page.goto(f"{URL}/approvals")
        shot(page, "approvals")

        page.goto(base)
        page.keyboard.press("Control+k")
        page.wait_for_selector("dialog#switcher[open]")
        shot(page, "customer-switcher", clip={"x": 0, "y": 0, "width": 900, "height": 520})
        page.keyboard.press("Escape")

        page.evaluate("localStorage.setItem('mb-menu', 'collapsed')")
        page.goto(f"{base}?tab=host")
        shot(page, "menu-collapsed")
        browser.close()


if __name__ == "__main__":
    main()
