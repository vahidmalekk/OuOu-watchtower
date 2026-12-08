package tools

// Screenshots are taken by a separate service (the "screenshot" container: Chromium behind a proxy
// that only reaches permitted addresses), not by a program inside the worker. The worker reports the
// service's browser version as this tool's version; any version is accepted.
var screenshotDescriptor = Descriptor{
	ID:             "screenshot",
	Name:           "Screenshots",
	Module:         ModuleScreenshot,
	Description:    "Opens every web page that answered the HTTP probe in a headless browser and keeps a picture of it, shown on the Screenshots page, in each host's details and in Telegram messages about new subdomains. Active: it loads the page like a visitor would, including the files the page references.",
	Builtin:        true,
	AnyVersion:     true,
	Intrusiveness:  Probe,
	OutputFormat:   "JPEG",
	PinnedVersion:  "Chromium",
	License:        "BSD-3-Clause (Chromium, in the screenshot image)",
	Homepage:       "https://www.chromium.org",
	DefaultEnabled: true,
	DisableEffect:  "No pictures of web pages are taken. Existing pictures stay until the hosts are deleted.",
	Options: []Option{
		{Key: "max_hosts", Label: "Pages per scan", Help: "Upper bound on the pictures taken in one scan. Hosts without a picture come first, then the oldest pictures.", Type: "int", Min: 1, Max: 2000, Default: 200},
		{Key: "refresh_days", Label: "Take a new picture after (days)", Help: "A host that already has a picture gets a new one when it is older than this. 0 takes a new picture in every scan.", Type: "int", Min: 0, Max: 90, Default: 7},
		{Key: "timeout_seconds", Label: "Time per page (seconds)", Help: "How long the browser may take to load one page. Slow sites, and sites that a vulnerability check is running against at the same time, need more.", Type: "int", Min: 5, Max: 120, Default: 40},
	},
}
