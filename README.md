# Auto Fill Login Browser Extension

A simple browser extension that allows you to save and auto-fill login credentials with one click.

## Features

- ✅ Save credentials for specific websites
- ✅ One-click auto-fill on login pages
- ✅ Secure local storage (credentials stored in browser)
- ✅ Support for multiple saved credentials
- ✅ Easy credential management

## Installation

### For Chrome/Edge:

1. Open your browser and navigate to:
   - **Chrome**: `chrome://extensions/`
   - **Edge**: `edge://extensions/`

2. Enable **Developer mode** (toggle in the top right corner)

3. Click **Load unpacked**

4. Select the folder containing this extension (`brower-extention`)

5. The extension icon should now appear in your browser toolbar

## Usage

### Saving Credentials:

1. Click the extension icon in your browser toolbar
2. Enter the website URL (e.g., `https://localhost:3000/login`)
3. Enter your email/username
4. Enter your password
5. Click **Save Credentials**

### Auto-Filling Credentials:

1. Navigate to the login page (e.g., `https://localhost:3000/login`)
2. Click the extension icon
3. Click **Auto Fill Now**
4. The credentials will be automatically filled in the form fields

## Notes

- The popup now **auto-fills Website URL** using your **current tab** URL.
- You can save **multiple accounts** per site/page and use **Use & Fill** to autofill.

## Backup (Export / Import)

- **Export (Encrypted)**: creates a `.json` file where passwords are **encrypted** using your passphrase (AES-GCM).
- **Import (Decrypt)**: restores from that encrypted backup file (requires the same passphrase).

## Security Notes

- All credentials are stored locally in your browser
- Credentials are never sent to external servers
- Use this extension only on trusted localhost/development environments
- For production sites, consider using browser's built-in password manager

## Troubleshooting

- **Auto-fill not working?** Make sure you're on the correct URL and the form fields are standard HTML inputs
- **Fields not detected?** The extension looks for common input field names/IDs. If your form uses custom names, you may need to update the selectors in `content.js`

## Browser Compatibility

- Chrome (Manifest V3)
- Edge (Manifest V3)
- Other Chromium-based browsers

## Files Structure

```
brower-extention/
├── manifest.json      # Extension configuration
├── popup.html         # Extension popup UI
├── popup.js           # Popup logic and credential management
├── content.js         # Script that runs on web pages for auto-fill
├── styles.css         # Popup styling
└── README.md          # This file
```

## Development

To modify the extension:

1. Edit the relevant files
2. Go to `chrome://extensions/`
3. Click the refresh icon on the extension card
4. Test your changes

## License

Free to use and modify for personal use.
# autofill-login-extension
