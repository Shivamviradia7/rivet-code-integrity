# API key privacy

Use `python manage_key.py --provider groq` in a separate PowerShell window you operate yourself. Enter the secret only at the hidden prompts, after the assistant has finished responding. Do not paste it into chat or put it in the command line.

On Windows you can instead double-click **setup-api-key.bat** in the project folder. It opens a local console, explains the hidden entry, and keeps the window open so you can read the final status. Paste the key and press Enter, then repeat at the confirmation prompt. No characters or dots will appear; this is expected.

The helper uses Python's hidden-input prompt, refuses non-interactive input and refuses the echoing fallback. It performs no API calls. On Windows it stores only DPAPI-protected ciphertext in the configured local database. Failed encryption never falls back to a plaintext file. It does not change cloud source-sharing consent. It does not log, print, return, or show a key prefix/suffix.

Afterward, start Rivet. In Provider Settings choose the matching provider, leave the key field blank, and save. The UI will show only whether a key is configured. Enable source sharing and test the connection when you are ready to use that provider. Environment-file support still exists, but `.env` is plaintext and is not the preferred route for this privacy requirement.

The local app must access the plaintext key briefly in memory and send it as authentication to the chosen provider over HTTPS. It is not included in model prompts; exact matching authentication-key text is also scrubbed from model data and cached responses as a defense in depth. Redirects are rejected, so credentials are not forwarded to redirected destinations. Keys are not exposed by the settings GET API, stored in browser localStorage, or intentionally included in request logs or reports.

## What encryption does and does not protect

Rivet uses user-scoped DPAPI, not the machine-wide flag. Microsoft explains that matching logon credentials can generally decrypt protected data. Another process running under your Windows account may therefore decrypt the database secret. Administrators, malware, debuggers, process-memory access and sufficiently privileged agents are not excluded by this design. Python cannot guarantee erasure of every temporary immutable string; the helper does not claim memory zeroization or clipboard erasure. Clear your clipboard yourself after entry.

Sources: [Microsoft CryptProtectData](https://learn.microsoft.com/en-us/windows/win32/api/dpapi/nf-dpapi-cryptprotectdata), [official OpenAI documentation on environment credentials](https://developers.openai.com/api/docs/guides/agents-api/environments/security).

To make “the coding agent cannot obtain this key” a technical guarantee, place the secret and app/broker under an account or isolated machine the agent cannot access or modify. Allow the agent to receive only results, not credentials or arbitrary execution on that trusted side. A password field, ignored `.env`, DPAPI, or a promise not to read a file does not establish that isolation.

The assistant has not been given a real key for this setup. Development tests use dummy secrets in temporary stores. The assistant should not inspect the real secret store, decrypt stored user keys, read a user's key-entry terminal, or request screenshots containing credentials.
