// Copyright (C) 2026 The BrowserPilot Authors
// SPDX-License-Identifier: GPL-3.0-or-later

package main

// The public application identifiers of the Psiphon network that the server
// entries belong to; they are not secrets. The remote server list is not
// configured on purpose: an exit stays on the one server it was given, so a
// tunnel that drops reconnects to that server and never to another one.
const psiphonBaseConfig = `{
  "PropagationChannelId": "FFFFFFFFFFFFFFFF",
  "SponsorId": "FFFFFFFFFFFFFFFF",
  "UseIndistinguishableTLS": true
}`
