#!/usr/bin/env python3
"""Reads the current Monthly and Annual subscription prices for every country from the
App Store Connect API and writes them to site/prices.json for the website.

Uses only the Python standard library plus the `openssl` command (for ES256 signing),
so nothing needs to be installed on the GitHub runner.

Environment variables (set as GitHub Secrets / Variables):
  ASC_ISSUER_ID     Issuer ID from App Store Connect > Users and Access > Integrations
  ASC_KEY_ID        Key ID of the API key
  ASC_PRIVATE_KEY   Full contents of the AuthKey_XXXX.p8 file
  ASC_APP_ID        The app's Apple ID (a number)
Optional:
  MIN_COUNTRIES     Refuse to publish if fewer countries are found (default 150)
  ASC_API_BASE      Only for testing against a mock server
"""
import base64, datetime, json, os, subprocess, sys, tempfile, time, urllib.parse, urllib.request

PRODUCTS = {
    "monthly": "com.duplicatephotocleaner.premium.monthly",
    "annual": "com.duplicatephotocleaner.premium.annual",
}
API = os.environ.get("ASC_API_BASE", "https://api.appstoreconnect.apple.com").rstrip("/")
OUT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "site", "prices.json")

# App Store Connect territory IDs are 3-letter codes; the website uses 2-letter codes.
A3 = {"AFG":"AF","ALB":"AL","DZA":"DZ","AGO":"AO","AIA":"AI","ATG":"AG","ARG":"AR","ARM":"AM","AUS":"AU","AUT":"AT",
"AZE":"AZ","BHS":"BS","BHR":"BH","BRB":"BB","BLR":"BY","BEL":"BE","BLZ":"BZ","BEN":"BJ","BMU":"BM","BTN":"BT","BOL":"BO",
"BIH":"BA","BWA":"BW","BRA":"BR","VGB":"VG","BRN":"BN","BGR":"BG","BFA":"BF","KHM":"KH","CMR":"CM","CAN":"CA","CPV":"CV",
"CYM":"KY","TCD":"TD","CHL":"CL","CHN":"CN","COL":"CO","COD":"CD","COG":"CG","CRI":"CR","CIV":"CI","HRV":"HR","CYP":"CY",
"CZE":"CZ","DNK":"DK","DMA":"DM","DOM":"DO","ECU":"EC","EGY":"EG","SLV":"SV","EST":"EE","SWZ":"SZ","FJI":"FJ","FIN":"FI",
"FRA":"FR","GAB":"GA","GMB":"GM","GEO":"GE","DEU":"DE","GHA":"GH","GRC":"GR","GRD":"GD","GTM":"GT","GNB":"GW","GUY":"GY",
"HND":"HN","HKG":"HK","HUN":"HU","ISL":"IS","IND":"IN","IDN":"ID","IRQ":"IQ","IRL":"IE","ISR":"IL","ITA":"IT","JAM":"JM",
"JPN":"JP","JOR":"JO","KAZ":"KZ","KEN":"KE","KOR":"KR","XKS":"XK","KWT":"KW","KGZ":"KG","LAO":"LA","LVA":"LV",
"LBN":"LB","LBR":"LR","LBY":"LY","LTU":"LT","LUX":"LU","MAC":"MO","MDG":"MG","MWI":"MW","MYS":"MY","MDV":"MV","MLI":"ML",
"MLT":"MT","MRT":"MR","MUS":"MU","MEX":"MX","FSM":"FM","MDA":"MD","MNG":"MN","MNE":"ME","MSR":"MS","MAR":"MA","MOZ":"MZ",
"MMR":"MM","NAM":"NA","NRU":"NR","NPL":"NP","NLD":"NL","NZL":"NZ","NIC":"NI","NER":"NE","NGA":"NG","MKD":"MK","NOR":"NO",
"OMN":"OM","PAK":"PK","PLW":"PW","PAN":"PA","PNG":"PG","PRY":"PY","PER":"PE","PHL":"PH","POL":"PL","PRT":"PT","QAT":"QA",
"ROU":"RO","RUS":"RU","RWA":"RW","STP":"ST","SAU":"SA","SEN":"SN","SRB":"RS","SYC":"SC","SLE":"SL","SGP":"SG","SVK":"SK",
"SVN":"SI","SLB":"SB","ZAF":"ZA","ESP":"ES","LKA":"LK","KNA":"KN","LCA":"LC","VCT":"VC","SUR":"SR","SWE":"SE","CHE":"CH",
"TWN":"TW","TJK":"TJ","TZA":"TZ","THA":"TH","TON":"TO","TTO":"TT","TUN":"TN","TUR":"TR","TKM":"TM","TCA":"TC","UGA":"UG",
"UKR":"UA","ARE":"AE","GBR":"GB","USA":"US","URY":"UY","UZB":"UZ","VUT":"VU","VEN":"VE","VNM":"VN","YEM":"YE","ZMB":"ZM",
"ZWE":"ZW","BGD":"BD","ETH":"ET","SOM":"SO","SDN":"SD","AND":"AD","MCO":"MC","SMR":"SM","LIE":"LI","PRI":"PR","GUM":"GU"}


def b64url(raw):
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def der_to_raw(sig):
    """OpenSSL returns an ASN.1 DER ECDSA signature; JWT needs the raw 64-byte r||s form."""
    def read_int(b, i):
        assert b[i] == 0x02
        n = b[i + 1]
        return int.from_bytes(b[i + 2:i + 2 + n], "big"), i + 2 + n
    i = 2 if sig[1] < 0x80 else 2 + (sig[1] & 0x7F)
    r, i = read_int(sig, i)
    s, _ = read_int(sig, i)
    return r.to_bytes(32, "big") + s.to_bytes(32, "big")


def make_token():
    key = os.environ["ASC_PRIVATE_KEY"].replace("\\n", "\n").strip() + "\n"
    head = b64url(json.dumps({"alg": "ES256", "kid": os.environ["ASC_KEY_ID"], "typ": "JWT"}).encode())
    now = int(time.time())
    body = b64url(json.dumps({"iss": os.environ["ASC_ISSUER_ID"], "iat": now, "exp": now + 1000,
                              "aud": "appstoreconnect-v1"}).encode())
    msg = f"{head}.{body}".encode()
    # The key is written to a private temporary file only for the signing call, then removed.
    fd, path = tempfile.mkstemp(suffix=".p8")
    try:
        with os.fdopen(fd, "w") as f:
            f.write(key)
        sig = subprocess.run(["openssl", "dgst", "-sha256", "-sign", path], input=msg,
                             capture_output=True, check=True).stdout
    finally:
        os.remove(path)
    return f"{head}.{body}.{b64url(der_to_raw(sig))}"


def get_all(token, url):
    """Follows `links.next` and returns (data, included) for every page."""
    data, included = [], []
    while url:
        req = urllib.request.Request(url, headers={"Authorization": f"Bearer {token}"})
        with urllib.request.urlopen(req, timeout=60) as r:
            page = json.load(r)
        data += page.get("data", [])
        included += page.get("included", [])
        url = page.get("links", {}).get("next")
    return data, included


def subscription_ids(token, app_id):
    _, subs = get_all(token, f"{API}/v1/apps/{app_id}/subscriptionGroups?include=subscriptions&limit=200&limit[subscriptions]=50")
    found = {s["attributes"]["productId"]: s["id"] for s in subs if s.get("type") == "subscriptions"}
    missing = [p for p in PRODUCTS.values() if p not in found]
    if missing:
        sys.exit("Subscription not found in App Store Connect: " + ", ".join(missing))
    return {plan: found[pid] for plan, pid in PRODUCTS.items()}


def available_territories(token, sub_id):
    """Countries where this subscription is on sale (its Availability in App Store Connect).
    Returns None if App Store Connect doesn't report it, so prices are then used as they are."""
    try:
        req = urllib.request.Request(f"{API}/v1/subscriptions/{sub_id}/subscriptionAvailability",
                                     headers={"Authorization": f"Bearer {token}"})
        with urllib.request.urlopen(req, timeout=60) as r:
            avail_id = json.load(r)["data"]["id"]
        terrs, _ = get_all(token, f"{API}/v1/subscriptionAvailabilities/{avail_id}/availableTerritories?limit=200")
        return {t["id"] for t in terrs}
    except Exception as e:  # noqa: BLE001 – availability is an extra filter, not required
        print(f"warning: availability not read for {sub_id} ({e}); using all priced countries", file=sys.stderr)
        return None


def current_prices(token, sub_id, today):
    on_sale = available_territories(token, sub_id)
    q = urllib.parse.urlencode({"include": "subscriptionPricePoint,territory", "limit": 200,
                                "fields[subscriptionPricePoints]": "customerPrice",
                                "fields[territories]": "currency"})
    prices, included = get_all(token, f"{API}/v1/subscriptions/{sub_id}/prices?{q}")
    points = {x["id"]: x["attributes"]["customerPrice"] for x in included if x["type"] == "subscriptionPricePoints"}
    ccy = {x["id"]: x["attributes"]["currency"] for x in included if x["type"] == "territories"}
    best = {}
    for p in prices:
        a, rel = p["attributes"], p["relationships"]
        if a.get("preserved"):
            continue  # kept only for existing subscribers, not what a new customer pays
        start = a.get("startDate") or "0000-00-00"
        if start > today:
            continue  # scheduled for a later date, not in effect yet
        terr = rel["territory"]["data"]["id"]
        if on_sale is not None and terr not in on_sale:
            continue  # priced, but not on sale in this country
        if terr not in best or start > best[terr][0]:
            best[terr] = (start, rel["subscriptionPricePoint"]["data"]["id"])
    out = {}
    for terr, (_, point) in best.items():
        code = A3.get(terr)
        if not code or point not in points or terr not in ccy:
            print(f"warning: skipped territory {terr}", file=sys.stderr)
            continue
        value = float(points[point])
        out[code] = {"c": ccy[terr], "p": int(value) if value == int(value) else value}
    return out


def main():
    token = make_token()
    today = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d")
    ids = subscription_ids(token, os.environ["ASC_APP_ID"])
    result = {plan: current_prices(token, sid, today) for plan, sid in ids.items()}

    # Safety checks: never publish a broken or partial price list.
    minimum = int(os.environ.get("MIN_COUNTRIES", "150"))
    for plan, rows in result.items():
        if len(rows) < minimum:
            sys.exit(f"Only {len(rows)} countries for {plan} (expected at least {minimum}); not publishing.")
        bad = [k for k, v in rows.items() if not (v["p"] > 0)]
        if bad:
            sys.exit(f"Invalid {plan} prices for {bad}; not publishing.")

    feed = {"updated": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "source": "App Store Connect", **result}
    os.makedirs(os.path.dirname(OUT), exist_ok=True)
    with open(OUT, "w", encoding="utf-8") as f:
        json.dump(feed, f, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    print(f"Wrote {OUT}: monthly {len(result['monthly'])} countries, annual {len(result['annual'])} countries.")


if __name__ == "__main__":
    main()
