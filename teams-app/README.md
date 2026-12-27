# Package the Teams app

Complete the [bot setup](../docs/SETUP.md#connect-and-install-the-bot) first.
The template uses [manifest schema 1.30](https://learn.microsoft.com/en-us/microsoft-365/extensibility/schema/?view=m365-app-1.30).
The ZIP contains the manifest and two generic PNG icons. You can replace the
192×192 colour icon and the 32×32 white outline on a transparent background.
Keep the filenames or update the manifest to match.

1. From Azure Bot **Settings → Configuration**, copy the Microsoft App ID.
   For the managed-identity bot this is the identity's client ID. Use it for
   `BOT_ID`, the Teams bot capability ID.
2. Generate a separate app GUID for `APP_ID` with `[guid]::NewGuid()`. Retain
   it for updates and increase the three-part package version each time.
   Use a new GUID for a test import so it cannot replace a deployed app.
3. Choose the app and developer display names and supply HTTPS developer,
   privacy and terms URLs for the deployment.
4. Run the packaging script in PowerShell 7 from the project folder. It
   writes the ZIP to a temporary folder outside the repository by default.
   Rebuilding with the same app ID and version replaces the ZIP with the
   same name in the output folder.

   ```powershell
   ./teams-app/New-TeamsAppPackage.ps1 -BotId '<bot-client-id>' -AppId ([guid]::NewGuid()) `
     -AppName 'Security Agent' -DeveloperName 'Example Developer' `
     -DeveloperUrl 'https://example.com/' -PrivacyUrl 'https://example.com/privacy' `
     -TermsUrl 'https://example.com/terms' -Version '1.0.0'
   ```

5. In **Teams Developer Portal → Apps → Import app**, validate the test ZIP.
   Upload it through Teams admin center or sideload if your assigned policy
   permits it. Install it in personal scope for the authorised test user.
   [Upload options](https://learn.microsoft.com/en-us/microsoftteams/platform/concepts/apps/apps-upload)

For manual packaging, copy `manifest.template.json` to `manifest.json`
outside the repo. Replace the seven placeholders with your values as JSON
strings, update `version` and place both icons beside it. Run this from the
staging folder. The three named files will be at the archive root.

```powershell
Compress-Archive -LiteralPath ./manifest.json, ./color.png, ./outline.png -DestinationPath ./security-agent.zip
```
