#!/usr/bin/env python3
"""Reapply the narrow AndroidAPS Tidepool browser integration after upstream sync."""
from pathlib import Path

auth = Path("plugins/sync/src/androidMain/kotlin/app/aaps/plugins/sync/tidepool/auth/AuthFlowOut.kt")
manifest = Path("app/src/main/AndroidManifest.xml")

if not auth.exists() or not manifest.exists():
    raise SystemExit("Expected AndroidAPS source files were not found; refusing to patch an unknown layout.")

source = auth.read_text(encoding="utf-8")
imports = (
    "import net.openid.appauth.browser.BrowserAllowList\n"
    "import net.openid.appauth.browser.VersionedBrowserMatcher"
)
required_imports = (
    "import net.openid.appauth.browser.BrowserDescriptor\n"
    "import net.openid.appauth.browser.BrowserMatcher\n"
)
if "BrowserDescriptor" not in source:
    if imports not in source:
        raise SystemExit("AppAuth imports changed upstream; refusing to guess.")
    source = source.replace(imports, imports.replace(
        "import net.openid.appauth.browser.VersionedBrowserMatcher",
        required_imports.rstrip() + "\nimport net.openid.appauth.browser.VersionedBrowserMatcher"
    ), 1)

old = """BrowserAllowList(
                        VersionedBrowserMatcher.CHROME_CUSTOM_TAB,
                        VersionedBrowserMatcher.FIREFOX_CUSTOM_TAB,
                        VersionedBrowserMatcher.SAMSUNG_CUSTOM_TAB
                    )"""
new = """BrowserAllowList(
                        VersionedBrowserMatcher.CHROME_CUSTOM_TAB,
                        VersionedBrowserMatcher.FIREFOX_CUSTOM_TAB,
                        VersionedBrowserMatcher.SAMSUNG_CUSTOM_TAB,
                        // Permit the user's Tidepool browser. AppAuth uses a Custom Tab if the
                        // browser provides one, otherwise it opens the normal HTTPS handler.
                        object : BrowserMatcher {
                            override fun matches(browser: BrowserDescriptor): Boolean =
                                browser.packageName == "com.tidbrowser"
                        }
                    )"""
if new not in source:
    count = source.count(old)
    if count != 1:
        raise SystemExit(f"Expected one known AppAuth browser allow-list block, found {count}; refusing to patch.")
    source = source.replace(old, new, 1)
auth.write_text(source, encoding="utf-8")

xml = manifest.read_text(encoding="utf-8")
query = """    <queries>
        <package android:name="com.tidbrowser" />
    </queries>

"""
if 'android:name="com.tidbrowser"' not in xml:
    marker = '    <application\n'
    if xml.count(marker) != 1:
        raise SystemExit("Could not find the application element in AndroidManifest.xml; refusing to patch.")
    xml = xml.replace(marker, query + marker, 1)
manifest.write_text(xml, encoding="utf-8")

print("Tidpool browser integration applied (com.tidbrowser, standalone browser mode).")
