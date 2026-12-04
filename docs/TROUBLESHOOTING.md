# Troubleshooting

| Symptom | What to check |
| --- | --- |
| The installer asks for Command Line Tools | Finish Apple’s installer, then run Open-GDU’s installer again from the extracted source folder. The first build also needs an internet connection. |
| The installer says Open-GDU is running | Choose **Quit Open-GDU** from the app or its menu bar popover, then rerun the installer. Hiding the window leaves Open-GDU running if the menu bar monitor is enabled. |
| A system scan has restricted access | Open **Preferences → Permissions** or use the access prompt when choosing a scan. Check Open-GDU in **System Settings → Privacy & Security → Full Disk Access**, quit, and reopen it. You can scan accessible folders while access is restricted. |
| A saved Cleanup Basket item is blocked or stale | Read its status, then use **Recheck paths**. If the file changed, inspect it again before adding it. For an interrupted operation, use **Past actions** to find any recorded recovery location. |
| ChatGPT asks you to connect again | Use **Connect AI** to sign in through your browser. A new local app signature, provider session expiry, or a Keychain access change can require reconnection. Scans and cleanup work without AI. |
| Finder and Overview show different space totals | **Volume available** is a live volume reading. **Scanned allocation** describes files the saved scan could enumerate. APFS snapshots, shared blocks and Trash can delay a change in available space. |

For a rollback, quit Open-GDU and run the previous [release’s](https://github.com/datasound-projects/open-gdu/releases) source installer. Keep a backup of any irreplaceable files and review unfinished operations in **Past actions** first.
