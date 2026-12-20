# Duplicate Photo Clean – App Store price sync

Every day at 06:00 UTC, GitHub Actions reads the current Monthly and Annual subscription
prices for every country from the App Store Connect API and publishes them to
`https://<github-name>.github.io/dpc-prices/prices.json`. The website's Pricing page loads that file.

- If anything fails (wrong key, fewer than 150 countries, a blank price), nothing is published and yesterday's file stays online.
- If the file can't be loaded, the website uses the prices built into its code.

## Secrets (Settings › Secrets and variables › Actions)

| Name | Value |
|---|---|
| `ASC_ISSUER_ID` | Issuer ID (App Store Connect › Users and Access › Integrations › App Store Connect API) |
| `ASC_KEY_ID` | Key ID of the API key |
| `ASC_PRIVATE_KEY` | Full text of the `AuthKey_XXXX.p8` file |
| `ASC_APP_ID` | The app's Apple ID (App Store Connect › App Information) |

Run it by hand any time from the **Actions** tab › **Sync App Store prices** › **Run workflow**.
