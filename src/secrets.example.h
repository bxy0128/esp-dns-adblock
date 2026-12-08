#pragma once
// Copy this file to secrets.h and fill in your WiFi credentials.
// secrets.h is gitignored so your credentials never get committed.
static const char* WIFI_SSID = "YOUR_WIFI_SSID";
static const char* WIFI_PASS = "YOUR_WIFI_PASSWORD";

// Optional: pin a fixed IPv4 config instead of DHCP. Use this when a second DHCP
// server on the LAN (e.g. another router whose DHCP was left on) races with the
// real router and hands out a wrong gateway/DNS -- DHCP can't be trusted then, a
// static config can. Pick an address outside the router's DHCP pool, or add an
// IP/MAC reservation for it on the router, so nothing else takes the same IP.
// Leave commented out to keep using DHCP.
// #define STATIC_IP   192, 168, 21, 100
// #define STATIC_GW   192, 168, 21, 1
// #define STATIC_MASK 255, 255, 255, 0
// #define STATIC_DNS  192, 168, 21, 1

// Auth for the dashboard's state-changing endpoints (/ban, /addblock, /upload,
// /update, /setupdate, /forgetwifi) and for network OTA (ArduinoOTA). These used
// to be wide open to anyone who could reach the device on the LAN — pick real
// values here, ideally not the same as your WiFi password.
static const char* WEB_USER = "admin";
static const char* WEB_PASS = "CHANGE_ME_WEB_PASSWORD";
static const char* OTA_PASS = "CHANGE_ME_OTA_PASSWORD";
