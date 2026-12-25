# Sign-in spike

Throwaway test page: does Google sign-in work in a web app installed to the home screen on iOS and Android, and does a silent sign-in work after an app restart and after the token expires (~1 hour)?

It tries three methods: (A) the Google Identity Services button with a popup, (B) silent One Tap, and (C) a full-page OpenID Connect redirect (`response_type=id_token`). Each attempt is logged on the device. Tokens stay in memory; only the email, expiry and outcome are stored, in the browser's local storage.

Published at https://nanda1605.github.io/sign-in-spike/. This repository will be deleted once the test is done.
