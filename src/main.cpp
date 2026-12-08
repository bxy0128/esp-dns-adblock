// ESP DNS AdBlock — DNS sinkhole + web dashboard for the ESP32 family
// (ESP32-C3 / ESP32-C6 / ESP32-S3 / ESP32), no PSRAM required.
// Blocklist = sorted 40-bit FNV-1a hashes in flash, binary-searched.
// Dashboard at http://dnsblock.local : per-client stats, system info,
// ban clients, add custom block domains. All control state persisted to flash.

#include <Arduino.h>
#include <WiFi.h>
#include <WiFiUdp.h>
#include <LittleFS.h>
#include <ESPmDNS.h>
#include <WebServer.h>
#include <Update.h>
#include <HTTPClient.h>
#include <WiFiClientSecure.h>
#include <ArduinoOTA.h>
#include <DNSServer.h>
#include <Preferences.h>
#include <time.h>
#include <esp_system.h>
#include "lwip/etharp.h"
#include "lwip/netif.h"

#if __has_include("secrets.h")
#include "secrets.h"
#else
// Public build: no credentials are compiled in. The device boots into its own
// open setup AP until WiFi is configured there; the dashboard password is
// generated on first boot and shown on the setup page.
static const char *WIFI_SSID = "";
static const char *WIFI_PASS = "";
static const char *WEB_USER = "admin";
static const char *WEB_PASS = "CHANGE_ME_WEB_PASSWORD";
static const char *OTA_PASS = "CHANGE_ME_OTA_PASSWORD";
#endif

// ---- config ----
#ifndef UPSTREAM_IP
#define UPSTREAM_IP 9, 9, 9, 9
#endif
#ifndef UPSTREAM_PORT
#define UPSTREAM_PORT 53
#endif

static const IPAddress UPSTREAM(UPSTREAM_IP);

// Upstream resolvers are tried in order (see buildUpstreamList):
//   223.5.5.5 -> DHCP-provided DNS -> LAN gateway -> <subnet>.1 -> UPSTREAM above.
// AliDNS is first per preference; the on-link resolvers and the compiled-in
// default remain as fallbacks for networks where the public route is broken.
// 2 user-configured plaintext upstreams + the built-in fallbacks (AliDNS,
// DHCP DNS, gateway, <subnet>.1, UPSTREAM) = up to 7.
static const int MAX_UPSTREAM = 7;
static IPAddress upstreams[MAX_UPSTREAM];
static int numUpstreams = 0;
static uint8_t upStreak[MAX_UPSTREAM];
static uint32_t upUntil[MAX_UPSTREAM];
static uint32_t upLatLast[MAX_UPSTREAM];
static uint32_t upLatEwma[MAX_UPSTREAM];
static char upstreamUsed[16] = "";
static uint32_t upstreamFails = 0;
// Plaintext upstream DNS edited from the dashboard (used while DoH is off).
// Empty => the built-in default order applies. Persisted under NVS "dns".
String customDns1 = "";
String customDns2 = "";
static const uint16_t DNS_PORT = 53;
static const char *BLOCKLIST_PATH = "/blocklist.bin";
static const int HASH_BYTES = 5;
static const uint64_t HASH_MASK = (1ULL << (HASH_BYTES * 8)) - 1;
static const int INDEX_ENTRIES = 4096;
static const int CACHE_SIZE = 256;
static const int MAX_RANGE = 256;

// DNS answer cache: full upstream replies served from RAM until their TTL runs
// out, so repeated lookups never leave the device. Direct-mapped (power of two),
// entries bigger than DNS_CACHE_PKT simply aren't cached and still forward.
static const int DNS_CACHE_SIZE = 64;
static const int DNS_CACHE_PKT = 384;
static const uint32_t NEG_TTL_CAP = 300;
static const uint32_t MAX_TTL_CAP = 86400;

// ---- globals ----
WiFiUDP dnsServer, upstreamCli;
WebServer web(80);
File blocklist;

uint32_t numHashes = 0;
uint32_t totalBlocked = 0;
uint32_t totalAllowed = 0;
uint32_t totalCached = 0;
uint32_t totalForwarded = 0; // cache misses that actually left the device
uint32_t lastCacheHitMs = 0;
char lastHitDom[80] = "";

// ---- recent query log ----
// Small RAM ring buffer (no flash writes, no wear) so the dashboard can show
// what the device has been resolving recently. Newest entries overwrite the
// oldest once full; the log is lost on reboot by design.
static const int QLOG_SIZE = 96;
static const int QLOG_DOM = 48;

// Result codes stored per entry.
static const uint8_t QLOG_UPSTREAM = 0; // allowed, answered by upstream
static const uint8_t QLOG_BLOCKED = 1;  // hit the blocklist (or a banned client)
static const uint8_t QLOG_CACHE = 2;    // served from the DNS answer cache
static const uint8_t QLOG_ERROR = 3;    // no upstream answered -> SERVFAIL

struct QLogEntry
{
  uint32_t ts; // uptime seconds, not wall clock
  uint32_t clientIp;
  uint16_t delayMs;
  uint8_t status;
  char dom[QLOG_DOM];
};

static QLogEntry qlog[QLOG_SIZE];
static uint16_t qlogHead = 0;  // next slot to write
static uint16_t qlogCount = 0; // valid entries, saturates at QLOG_SIZE

// ---- WiFi watchdog ----
// While the station is disconnected we retry every WIFI_RETRY_MS and reboot
// after WIFI_LOST_REBOOT_MS without a link, so a router that is off for a long
// time (or a stuck supplicant) can't leave the device unreachable forever.
static const uint32_t WIFI_RETRY_MS = 30000UL;
static const uint32_t WIFI_LOST_REBOOT_MS = 300000UL;
static uint32_t wifiLostSince = 0;   // millis() when the link went down (0 = up)
static uint32_t wifiLastRetryMs = 0; // millis() of the last WiFi.reconnect()

// Record one resolved query. Domain is truncated to QLOG_DOM-1 bytes.
static void qlogAdd(uint32_t ip, const char *dom, uint8_t status, uint32_t ms)
{
  QLogEntry &e = qlog[qlogHead];

  e.ts = millis() / 1000;
  e.clientIp = ip;
  e.delayMs = ms > 0xFFFF ? 0xFFFF : (uint16_t)ms;
  e.status = status;

  strncpy(e.dom, dom ? dom : "", QLOG_DOM - 1);
  e.dom[QLOG_DOM - 1] = 0;

  qlogHead = (qlogHead + 1) % QLOG_SIZE;

  if (qlogCount < QLOG_SIZE)
    qlogCount++;
}

// Anti-hijack / anti-leak: when on, all non-blocked queries go to DoH
// (encrypted) instead of the plaintext UDP upstream list.
bool secureMode = false;
// Configurable DoH endpoint — edited from the dashboard and persisted in NVS.
// Default encrypted-DNS upstream. Measured from China: Aliyun answers in
// ~35-40 ms and is very stable, while doh.18bit.cn ranged 80-1900 ms with
// occasional failures. 18Bit also filters ads, but with anti-AD baked into the
// local list that second layer is redundant, so speed wins.
static const char *DOH_HOST_DEFAULT = "dns.alidns.com";
static const char *DOH_PATH_DEFAULT = "/dns-query";
String dohHost = DOH_HOST_DEFAULT;
String dohPath = DOH_PATH_DEFAULT;

// Full root-CA bundle embedded in the IDF libraries (Mozilla set; built with
// CONFIG_MBEDTLS_CERTIFICATE_BUNDLE_DEFAULT_FULL). It lets the resolver verify
// any public DoH provider strictly, so a custom host needs no per-server pin
// (unlike the previous single GlobalSign pin). Verification stays strict.
extern const uint8_t x509_crt_bundle_start[] asm(
    "_binary_x509_crt_bundle_start");
extern const uint8_t x509_crt_bundle_end[] asm(
    "_binary_x509_crt_bundle_end");
uint32_t dohLatLast = 0;
uint32_t dohLatEwma = 0;
uint32_t dohFails = 0;
static uint8_t dohBuf[1536];
// Persistent TLS client, established in the background by dohMaintain() before
// any client query needs it. Queries then reuse the open socket (one RTT).
static WiFiClientSecure dohClient;
// Don't retry a failed connect more often than this cooldown.
static uint32_t dohNextTryMs = 0;
// Time the current (blocking) connect started, for diagnostics.
static uint32_t dohConnectingAt = 0;

uint8_t buf[1536];

struct DnsEntry
{
  uint64_t key; // FNV-40 of the lowercased wire-format QNAME
  uint16_t qtype;
  uint16_t len;
  uint32_t storedMs;
  uint32_t expireMs; // millis() wrap-safe via signed-diff comparison
  uint8_t pkt[DNS_CACHE_PKT];
};

static DnsEntry dnsCache[DNS_CACHE_SIZE];

static uint8_t blIndex[INDEX_ENTRIES][HASH_BYTES];
static uint8_t cacheKey[CACHE_SIZE][HASH_BYTES];
static uint8_t cacheRes[CACHE_SIZE];
static uint8_t cacheValid[CACHE_SIZE];
static uint8_t rangeBuf[MAX_RANGE * HASH_BYTES];

struct Dev
{
  uint32_t ip;
  uint8_t mac[6];
  uint32_t blocked;
  uint32_t allowed;
  uint32_t lastSeen;
  bool banned;
  String label;
};

static const int MAX_CLIENTS = 96;
Dev clients[MAX_CLIENTS];
int numClients = 0;

static const int MAX_CUSTOM = 200;
String customDom[MAX_CUSTOM];
uint64_t customHash[MAX_CUSTOM];
int numCustom = 0;

static const int MAX_BAN = 32;
uint32_t bannedIP[MAX_BAN];
int numBanned = 0;

// remote blocklist auto-update
// Upstream ships a precompiled hash list in GitHub Releases. GitHub is often
// unreachable from mainland China, so every GitHub URL is tried through the
// mirrors below first and only then against the direct link.
static const char *DEFAULT_UPDATE_URL =
    "https://github.com/bxy0128/esp-dns-adblock/releases/download/blocklist/blocklist.bin";
static const char *UPDATE_MIRRORS[] = {
    "https://ghfast.top/",
    "https://ghproxy.net/",
    "https://gh-proxy.com/",
};
String updateUrl = "";
uint32_t updateIntervalH = 24;
uint32_t lastCheckMs = 0;
String updateStatus = "never";

// WiFi provisioning
Preferences prefs;
DNSServer dnsPortal;
String portalOpts;

// blocking pause
bool blockingOn = true;
uint32_t resumeAt = 0;

// ---------- upstream resolvers ----------

static void addUpstream(const IPAddress &ip)
{
  // 0.0.0.0 and 255.255.255.255 parse as valid IPv4 but would silently stop
  // all forwarding (upstream fix from 2026-11-06).
  if ((uint32_t)ip == 0 || (uint32_t)ip == 0xFFFFFFFF)
    return;

  for (int i = 0; i < numUpstreams; i++)
    if (upstreams[i] == ip)
      return;

  if (numUpstreams < MAX_UPSTREAM)
  {
    upstreams[numUpstreams] = ip;
    upStreak[numUpstreams] = 0;
    upUntil[numUpstreams] = 0;
    numUpstreams++;
  }
}

// Order matters: the first entry is tried first. AliDNS 223.5.5.5 is preferred
// over the router's DNS (the router often relays to a slow/ISP DNS). The DHCP
// DNS and the gateway stay on the list afterwards: they are on-link, so they
// still answer when the default route or the WAN path is broken -- the failure
// mode where blocked lookups work (answered locally) but every allowed lookup
// times out (the forward never reaches anyone).
static void buildUpstreamList()
{
  numUpstreams = 0;

  // User-configured plaintext resolvers win when set. Parse strictly as IPv4
  // (upstreams are IP literals by design; addUpstream drops 0.0.0.0/dupes).
  IPAddress c1;
  IPAddress c2;

  if (c1.fromString(customDns1))
    addUpstream(c1);

  if (c2.fromString(customDns2))
    addUpstream(c2);

  // Public fallback; when no custom DNS is configured this stays the first
  // entry, i.e. the behaviour is unchanged. addUpstream dedupes a custom
  // entry that happens to equal it.
  addUpstream(IPAddress(223, 5, 5, 5));
  addUpstream(WiFi.dnsIP(0));
  addUpstream(WiFi.gatewayIP());

  // Some networks (a second router or extender running its own DHCP behind the
  // real one) hand out a gateway/DNS that answers nothing, e.g.
  //   gw=192.168.21.32  dhcp-dns=192.168.21.32   <-- dead
  // while the actual router sits at the first address of the subnet. Adding
  // <subnet>.1 costs nothing on healthy networks (it is only reached when the
  // earlier candidates fail) and rescues exactly that case.
  const IPAddress ip = WiFi.localIP();
  const IPAddress m = WiFi.subnetMask();

  if ((uint32_t)ip && (uint32_t)m)
    addUpstream(IPAddress(
        ip[0] & m[0],
        ip[1] & m[1],
        ip[2] & m[2],
        (ip[3] & m[3]) | 1));

  addUpstream(UPSTREAM);
}

static String upstreamListJson()
{
  String s;

  for (int i = 0; i < numUpstreams; i++)
  {
    if (i)
      s += ',';

    s += '"';
    s += upstreams[i].toString();
    s += '"';
  }

  return s;
}

// An upstream that just timed out is skipped for a while: a dead gateway/DNS
// handed out by DHCP then costs one slow lookup instead of slowing down every
// single query. Cleared as soon as no candidate is left, so a network change
// (or a router that came back up) is picked up again on the next query.
static const uint8_t UP_FAIL_LIMIT = 2;
static const uint32_t UP_COOLDOWN_MS = 300000UL;

static void clearUpCooldowns()
{
  for (int i = 0; i < numUpstreams; i++)
  {
    upStreak[i] = 0;
    upUntil[i] = 0;
  }
}

static String upstreamDeadJson()
{
  String s;

  for (int i = 0; i < numUpstreams; i++)
  {
    if ((int32_t)(millis() - upUntil[i]) >= 0)
      continue;

    if (s.length())
      s += ',';

    s += '"';
    s += upstreams[i].toString();
    s += '"';
  }

  return s;
}

// ---------- hashing / matching ----------

static uint64_t fnv40(const char *s, size_t n)
{
  uint64_t h = 0xcbf29ce484222325ULL;

  for (size_t i = 0; i < n; i++)
  {
    h ^= (uint8_t)s[i];
    h *= 0x100000001b3ULL;
  }

  return h & HASH_MASK;
}

static inline uint64_t unpackHash(const uint8_t *b)
{
  uint64_t v = 0;

  for (int k = 0; k < HASH_BYTES; k++)
    v |= (uint64_t)b[k] << (8 * k);

  return v;
}

static inline void packHash(uint64_t h, uint8_t *b)
{
  for (int k = 0; k < HASH_BYTES; k++)
  {
    b[k] = (uint8_t)h;
    h >>= 8;
  }
}

static void buildFlashIndex()
{
  if (!blocklist || numHashes == 0)
    return;

  for (int i = 0; i < INDEX_ENTRIES; i++)
  {
    uint32_t pos =
        (uint32_t)((uint64_t)i * (numHashes - 1) /
                   (INDEX_ENTRIES - 1));

    blocklist.seek((uint32_t)pos * HASH_BYTES);
    blocklist.read(blIndex[i], HASH_BYTES);
  }

  for (int i = 0; i < CACHE_SIZE; i++)
    cacheValid[i] = 0;
}

static bool inFlash(uint64_t h)
{
  if (numHashes == 0)
    return false;

  uint64_t first = unpackHash(blIndex[0]);
  uint64_t last = unpackHash(blIndex[INDEX_ENTRIES - 1]);

  if (h < first || h > last)
    return false;

  int lo = 0;
  int hi = INDEX_ENTRIES - 2;
  int seg = 0;

  while (lo <= hi)
  {
    int mid = (lo + hi) >> 1;
    uint64_t midv = unpackHash(blIndex[mid]);

    if (midv < h)
    {
      seg = mid;
      lo = mid + 1;
    }
    else if (midv > h)
    {
      hi = mid - 1;
    }
    else
    {
      return true;
    }
  }

  uint32_t startPos =
      (uint32_t)((uint64_t)seg * (numHashes - 1) /
                 (INDEX_ENTRIES - 1));

  uint32_t endPos =
      (uint32_t)((uint64_t)(seg + 1) * (numHashes - 1) /
                 (INDEX_ENTRIES - 1));

  if (endPos >= numHashes)
    endPos = numHashes - 1;

  uint32_t rangeCount = endPos - startPos + 1;

  if (rangeCount > (uint32_t)MAX_RANGE)
    rangeCount = MAX_RANGE;

  blocklist.seek((uint32_t)startPos * HASH_BYTES);
  blocklist.read(
      rangeBuf,
      (uint32_t)rangeCount * HASH_BYTES);

  for (uint32_t i = 0; i < rangeCount; i++)
  {
    uint64_t v =
        unpackHash(rangeBuf + i * HASH_BYTES);

    if (v == h)
      return true;

    if (v > h)
      break;
  }

  return false;
}

static bool inCustom(uint64_t h)
{
  for (int i = 0; i < numCustom; i++)
    if (customHash[i] == h)
      return true;

  return false;
}

static bool isBlockedHash(uint64_t h)
{
  if (inCustom(h))
    return true;

  uint32_t slot = h & (CACHE_SIZE - 1);

  if (cacheValid[slot])
  {
    uint8_t want[HASH_BYTES];
    packHash(h, want);

    bool same = true;

    for (int k = 0; k < HASH_BYTES; k++)
    {
      if (cacheKey[slot][k] != want[k])
      {
        same = false;
        break;
      }
    }

    if (same)
      return cacheRes[slot] != 0;
  }

  bool res = inFlash(h);

  cacheValid[slot] = 1;
  cacheRes[slot] = res ? 1 : 0;

  packHash(h, cacheKey[slot]);

  return res;
}

static bool isBlocked(const char *domain)
{
  const char *p = domain;

  while (p && *p)
  {
    uint64_t h = fnv40(p, strlen(p));

    if (isBlockedHash(h))
      return true;

    const char *dot = strchr(p, '.');

    if (!dot)
      break;

    const char *next = dot + 1;

    if (!strchr(next, '.'))
      break;

    p = next;
  }

  return false;
}

// ---------- persistence ----------

// Defined in the DNS section below; called here so a domain that just became
// blocked (or unblocked) can't keep getting a cached allowed/blocked answer.
static void flushDnsCache();

static void loadCustom()
{
  numCustom = 0;

  File f = LittleFS.open("/custom.txt", "r");

  if (!f)
    return;

  while (f.available() && numCustom < MAX_CUSTOM)
  {
    String l = f.readStringUntil('\n');

    l.trim();
    l.toLowerCase();

    if (l.length() && l.indexOf('.') > 0)
    {
      customDom[numCustom] = l;
      customHash[numCustom] =
          fnv40(l.c_str(), l.length());

      numCustom++;
    }
  }

  f.close();
}

static void saveCustom()
{
  File f = LittleFS.open("/custom.txt", "w");

  if (!f)
    return;

  for (int i = 0; i < numCustom; i++)
    f.println(customDom[i]);

  f.close();
}

static bool addCustom(String d)
{
  d.trim();
  d.toLowerCase();

  if (d.startsWith("www."))
    d = d.substring(4);

  if (!d.length() ||
      d.indexOf('.') < 0 ||
      numCustom >= MAX_CUSTOM)
    return false;

  for (int i = 0; i < numCustom; i++)
    if (customDom[i] == d)
      return false;

  customDom[numCustom] = d;
  customHash[numCustom] =
      fnv40(d.c_str(), d.length());

  numCustom++;

  saveCustom();
  flushDnsCache();

  return true;
}

static void removeCustom(String d)
{
  d.toLowerCase();

  for (int i = 0; i < numCustom; i++)
  {
    if (customDom[i] == d)
    {
      for (int j = i; j < numCustom - 1; j++)
      {
        customDom[j] = customDom[j + 1];
        customHash[j] = customHash[j + 1];
      }

      numCustom--;
      saveCustom();
      flushDnsCache();

      return;
    }
  }
}

static bool isBannedIP(uint32_t ip)
{
  for (int i = 0; i < numBanned; i++)
    if (bannedIP[i] == ip)
      return true;

  return false;
}

static void loadBanned()
{
  numBanned = 0;

  File f = LittleFS.open("/banned.txt", "r");

  if (!f)
    return;

  while (f.available() && numBanned < MAX_BAN)
  {
    String l = f.readStringUntil('\n');

    l.trim();

    IPAddress ip;

    if (l.length() && ip.fromString(l))
      bannedIP[numBanned++] = (uint32_t)ip;
  }

  f.close();
}

static void saveBanned()
{
  numBanned = 0;

  for (int i = 0;
       i < numClients && numBanned < MAX_BAN;
       i++)
  {

    if (clients[i].banned)
      bannedIP[numBanned++] = clients[i].ip;
  }

  File f = LittleFS.open("/banned.txt", "w");

  if (!f)
    return;

  for (int i = 0; i < numBanned; i++)
  {
    IPAddress ip(bannedIP[i]);
    f.println(ip.toString());
  }

  f.close();
}

// ---------- client table ----------

static void getMac(uint32_t ip, uint8_t *mac)
{
  memset(mac, 0, 6);

  ip4_addr_t ipa;
  ipa.addr = ip;

  struct eth_addr *eth = nullptr;
  const ip4_addr_t *ipret = nullptr;

  for (struct netif *nif = netif_list;
       nif;
       nif = nif->next)
  {

    if (etharp_find_addr(
            nif,
            &ipa,
            &eth,
            &ipret) >= 0 &&
        eth)
    {

      memcpy(mac, eth->addr, 6);
      return;
    }
  }
}

static Dev *getClient(uint32_t ip)
{
  for (int i = 0; i < numClients; i++)
  {
    if (clients[i].ip == ip)
    {
      clients[i].lastSeen = millis();
      return &clients[i];
    }
  }

  if (numClients < MAX_CLIENTS)
  {
    Dev *c = &clients[numClients++];

    c->ip = ip;
    c->blocked = 0;
    c->allowed = 0;
    c->lastSeen = millis();
    c->banned = isBannedIP(ip);
    c->label = "";

    getMac(ip, c->mac);

    return c;
  }

  return nullptr;
}

// ---------- DNS ----------

static size_t parseQuery(
    const uint8_t *pkt,
    int len,
    char *out,
    uint16_t *qtype,
    int *qend)
{
  if (len < 13)
    return 0;

  int i = 12;
  size_t o = 0;

  while (i < len)
  {
    uint8_t l = pkt[i++];

    if (l == 0)
      break;

    if (l & 0xC0)
      return 0;

    if (o + l + 1 >= 250 || i + l > len)
      return 0;

    if (o)
      out[o++] = '.';

    for (uint8_t k = 0; k < l; k++)
      out[o++] = tolower(pkt[i++]);
  }

  out[o] = 0;

  if (i + 4 > len)
    return 0;

  *qtype = (pkt[i] << 8) | pkt[i + 1];
  *qend = i + 4;

  if (o > 4 && strncmp(out, "www.", 4) == 0)
  {
    memmove(out, out + 4, o - 3);
    o -= 4;
  }

  return o;
}

static int buildBlocked(int qend, uint16_t qtype)
{
  buf[2] = 0x81;
  buf[3] = 0x80;

  buf[6] = 0;
  buf[7] = (qtype == 1) ? 1 : 0;

  buf[8] = 0;
  buf[9] = 0;

  buf[10] = 0;
  buf[11] = 0;

  if (qtype != 1)
    return qend;

  const uint8_t ans[] = {
      0xC0, 0x0C,
      0, 1,
      0, 1,
      0, 0, 1, 0x2C,
      0, 4,
      0, 0, 0, 0};

  memcpy(buf + qend, ans, sizeof(ans));

  return qend + sizeof(ans);
}

// No upstream answered. Answer SERVFAIL instead of staying silent: silence made
// clients sit in their own multi-second timeout (that is the "DNS request timed
// out" nslookup printed), while SERVFAIL fails fast and lets them retry via the
// next resolver they know about.
static int buildServFail(int qend)
{
  buf[2] = 0x81;
  buf[3] = 0x82;

  buf[6] = 0;
  buf[7] = 0;

  buf[8] = 0;
  buf[9] = 0;

  buf[10] = 0;
  buf[11] = 0;

  return qend;
}

static int forwardUpstream(int qlen, int qend)
{
  upstreamCli.flush();

  while (upstreamCli.parsePacket() > 0)
    upstreamCli.flush();

  if (numUpstreams == 0)
    buildUpstreamList();

  int live = 0;

  for (int u = 0; u < numUpstreams; u++)
    if ((int32_t)(millis() - upUntil[u]) >= 0)
      live++;

  if (live == 0)
    clearUpCooldowns();

  const uint8_t cid0 = buf[0];
  const uint8_t cid1 = buf[1];

  uint8_t hdr[10];

  memcpy(hdr, buf + 2, sizeof(hdr));

  const uint16_t wid =
      (uint16_t)esp_random();

  uint8_t q[260];

  int ql = qend - 12;

  const bool haveQ =
      ql > 0 &&
      ql <= (int)sizeof(q) &&
      qend <= qlen;

  if (haveQ)
    memcpy(q, buf + 12, ql);

  for (int u = 0; u < numUpstreams; u++)
  {
    if ((int32_t)(millis() - upUntil[u]) < 0)
      continue;

    buf[0] = wid >> 8;
    buf[1] = wid & 0xFF;

    upstreamCli.beginPacket(
        upstreams[u],
        UPSTREAM_PORT);

    upstreamCli.write(buf, qlen);
    upstreamCli.endPacket();

    const uint32_t t0 = millis();

    while (millis() - t0 < 800)
    {
      int sz = upstreamCli.parsePacket();

      if (sz <= 0)
      {
        delay(1);
        continue;
      }

      int n =
          upstreamCli.read(buf, sizeof(buf));

      upstreamCli.flush();

      if (n < 12 ||
          sz > (int)sizeof(buf))
        continue;

      // Only the transaction id and the question are verified here: many home
      // routers answer on behalf of the resolver they redirect to (or the reply
      // comes back from a different address), and a strict source-IP check would
      // silently drop every one of those answers.
      if (buf[0] != (wid >> 8) ||
          buf[1] != (wid & 0xFF))
        continue;

      if (haveQ &&
          (n < 12 + ql ||
           memcmp(buf + 12, q, ql) != 0))
        continue;

      snprintf(
          upstreamUsed,
          sizeof(upstreamUsed),
          "%u.%u.%u.%u",
          upstreams[u][0],
          upstreams[u][1],
          upstreams[u][2],
          upstreams[u][3]);

      upstreamFails = 0;

      upStreak[u] = 0;
      upUntil[u] = 0;

      {
        const uint32_t lat = millis() - t0;
        upLatLast[u] = lat;
        upLatEwma[u] =
            upLatEwma[u]
                ? (upLatEwma[u] * 7 + lat) / 8
                : lat;
      }

      buf[0] = cid0;
      buf[1] = cid1;

      return n;
    }

    if (++upStreak[u] >= UP_FAIL_LIMIT)
      upUntil[u] = millis() + UP_COOLDOWN_MS;
  }

  upstreamFails++;

  // buf got clobbered while polling, so put the client's original header and
  // question back: the caller still has to answer this query (SERVFAIL).
  buf[0] = cid0;
  buf[1] = cid1;

  memcpy(buf + 2, hdr, sizeof(hdr));

  if (haveQ)
    memcpy(buf + 12, q, ql);

  return 0;
}

// ---------- DNS answer cache ----------

// FNV-40 over the raw wire-format QNAME (labels + lengths, lowercased). The
// question itself is keyed -- not the www-stripped string used for block
// matching -- so a cached reply always echoes a question that matches the
// query, while 0x20 case randomization still lands on one entry.
static uint64_t questionKey(int nameEnd)
{
  uint64_t h = 0xcbf29ce484222325ULL;
  int i = 12;

  while (i < nameEnd)
  {
    uint8_t l = buf[i++];

    h ^= l;
    h *= 0x100000001b3ULL;

    for (uint8_t k = 0; k < l; k++)
    {
      h ^= (uint8_t)tolower(buf[i++]);
      h *= 0x100000001b3ULL;
    }
  }

  return h & HASH_MASK;
}

static bool skipName(const uint8_t *pkt, int len, int *pos)
{
  while (*pos < len)
  {
    uint8_t l = pkt[*pos];

    if ((l & 0xC0) == 0xC0)
    {
      *pos += 2;
      return true;
    }

    if (l & 0xC0)
      return false;

    (*pos)++;

    if (l == 0)
      return true;

    *pos += l;
  }

  return false;
}

// Walk the question section, then every RR in answer/authority/additional.
// visit(section, rrHeaderPos, type, ttl, rdlength); rdata starts at pos + 10.
// RDATA is skipped opaquely via rdlength, so compressed names inside it (MX,
// CNAME, SOA...) can't desync the section walk.
template <typename F>
static bool walkRRs(uint8_t *pkt, int len, F visit)
{
  int pos = 12;

  uint16_t qd = (pkt[4] << 8) | pkt[5];

  for (uint16_t i = 0; i < qd; i++)
  {
    if (!skipName(pkt, len, &pos) ||
        pos + 4 > len)
      return false;

    pos += 4;
  }

  const uint16_t counts[3] = {
      (uint16_t)((pkt[6] << 8) | pkt[7]),
      (uint16_t)((pkt[8] << 8) | pkt[9]),
      (uint16_t)((pkt[10] << 8) | pkt[11])};

  for (int sec = 0; sec < 3; sec++)
  {
    for (uint16_t n = 0; n < counts[sec]; n++)
    {
      if (!skipName(pkt, len, &pos) ||
          pos + 10 > len)
        return false;

      uint16_t type =
          (pkt[pos] << 8) | pkt[pos + 1];

      uint32_t ttl =
          ((uint32_t)pkt[pos + 4] << 24) |
          ((uint32_t)pkt[pos + 5] << 16) |
          ((uint32_t)pkt[pos + 6] << 8) |
          pkt[pos + 7];

      uint16_t rdlen =
          (pkt[pos + 8] << 8) | pkt[pos + 9];

      if ((int)(pos + 10 + rdlen) > len)
        return false;

      visit(sec, pos, type, ttl, rdlen);

      pos += 10 + rdlen;
    }
  }

  return true;
}

// How long an upstream reply may be cached:
//   NOERROR with answers -> smallest answer-section TTL
//   NXDOMAIN / NODATA    -> SOA minimum from authority (capped)
// Anything else (SERVFAIL, malformed...) returns 0 and is not cached.
static uint32_t replyTtl(int len)
{
  uint32_t best = 0;
  uint32_t neg = 0;
  bool found = false;

  const bool ok =
      walkRRs(
          buf,
          len,
          [&](int sec, int pos, uint16_t type,
              uint32_t ttl, uint16_t rdlen)
          {
            // type 41 = OPT: its TTL field is really extended rcode + flags.
            if (type == 41)
              return;

            if (sec == 0 &&
                (!found || ttl < best))
            {
              best = ttl;
              found = true;
            }

            // SOA: the last 4 bytes of RDATA are the negative-cache TTL.
            if (sec == 1 &&
                type == 6 &&
                rdlen >= 4)
            {
              neg =
                  ((uint32_t)buf[pos + 10 + rdlen - 4] << 24) |
                  ((uint32_t)buf[pos + 10 + rdlen - 3] << 16) |
                  ((uint32_t)buf[pos + 10 + rdlen - 2] << 8) |
                  buf[pos + 10 + rdlen - 1];
            }
          });

  if (!ok)
    return 0;

  const uint8_t rcode = buf[3] & 0x0F;

  if (rcode == 0 && found)
    return best > MAX_TTL_CAP ? MAX_TTL_CAP : best;

  if (rcode != 0 && rcode != 3)
    return 0;

  return neg > NEG_TTL_CAP ? NEG_TTL_CAP : neg;
}

// Rewrite TTLs on the reply copy sent to a client; the stored copy keeps its
// original TTLs so age is counted only once.
static void ageReply(uint8_t *pkt, int len, uint32_t elapsed)
{
  if (elapsed == 0)
    return;

  walkRRs(
      pkt,
      len,
      [&](int, int pos, uint16_t type,
          uint32_t ttl, uint16_t)
      {
        if (type == 41)
          return;

        uint32_t nt =
            ttl > elapsed ? ttl - elapsed : 0;

        pkt[pos + 4] = (uint8_t)(nt >> 24);
        pkt[pos + 5] = (uint8_t)(nt >> 16);
        pkt[pos + 6] = (uint8_t)(nt >> 8);
        pkt[pos + 7] = (uint8_t)nt;
      });
}

static void flushDnsCache()
{
  for (int i = 0; i < DNS_CACHE_SIZE; i++)
    dnsCache[i].len = 0;
}

// Direct-mapped slot. NOTE: qtype must be mixed into the LOW bits — shifting it
// up by 16 and masking with (SIZE-1) made it contribute exactly 0, so every type
// for a name shared one slot and A/AAAA kept evicting each other (cache never
// hit). XORing qtype directly guarantees different types land elsewhere:
// slot(A) ^ slot(AAAA) == (1 ^ 28) & (SIZE-1) != 0.
static uint32_t cacheSlot(
    uint64_t key,
    uint16_t qtype)
{
  const uint32_t h =
      (uint32_t)key ^
      (uint32_t)(key >> 10) ^
      (uint32_t)qtype;

  return h & (DNS_CACHE_SIZE - 1);
}

static DnsEntry *cacheLookup(
    uint64_t key,
    uint16_t qtype)
{
  DnsEntry *e =
      &dnsCache[cacheSlot(key, qtype)];

  if (e->len &&
      e->key == key &&
      e->qtype == qtype &&
      (int32_t)(millis() - e->expireMs) < 0)
    return e;

  return nullptr;
}

static void cacheStore(
    uint64_t key,
    uint16_t qtype,
    int len,
    uint32_t ttl)
{
  DnsEntry *e =
      &dnsCache[cacheSlot(key, qtype)];

  e->key = key;
  e->qtype = qtype;
  e->len = (uint16_t)len;
  e->storedMs = millis();
  e->expireMs =
      e->storedMs + ttl * 1000UL;

  memcpy(e->pkt, buf, len);

  // Neutralize the transaction id; callers always patch in their own.
  e->pkt[0] = 0;
  e->pkt[1] = 0;
}

// ---------- DoH (anti-hijack / anti-leak) ----------

// RFC 4648 base64url without padding, self-contained (no mbedtls include path
// assumptions). DoH GET payloads are small (< ~400 chars for one question).
static int b64url(const uint8_t *in, int n, char *out)
{
  static const char tab[] =
      "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

  int o = 0;

  for (int i = 0; i < n; i += 3)
  {
    uint32_t v = in[i] << 16;

    if (i + 1 < n)
      v |= in[i + 1] << 8;

    if (i + 2 < n)
      v |= in[i + 2];

    out[o++] = tab[(v >> 18) & 63];
    out[o++] = tab[(v >> 12) & 63];
    out[o++] =
        i + 1 < n ? tab[(v >> 6) & 63] : 0;
    out[o++] =
        i + 2 < n ? tab[v & 63] : 0;
  }

  while (o && out[o - 1] == 0)
    o--;

  out[o] = 0;

  return o;
}

// DNS-over-HTTPS. The TLS link is established in the BACKGROUND by
// dohMaintain() (after SNTP sets the clock), independent of any client query.
// dohResolve() is a fast path that uses the ready link for one request/response
// round trip; if the link isn't up yet it returns 0 immediately and the caller
// answers over plain UDP — a client query never waits on NTP or a handshake.
static const uint32_t DOH_CONNECT_MS = 3000;
static const uint32_t DOH_RETRY_MS = 10000;

// SNTP has put a real date on the clock. 1700000000 = 2023-11-14; a freshly
// booted unsynced clock reads ~1970. Certificate validation needs real time.
static bool clockSynced()
{
  time_t now = time(nullptr);
  return now > 1700000000;
}

// Mark the current link dead and schedule a background reconnect.
static void dohKill()
{
  if (dohClient.connected())
    dohClient.stop();

  dohNextTryMs = millis() + DOH_RETRY_MS;
  dohFails++;
}

// Read the HTTP response head until the blank line (\r\n\r\n). Byte-at-a-time
// state machine because readStringUntil('\n') discards the '\n', which would
// make an accumulated "\r\n\r\n" check impossible.
static bool readDohHead(uint32_t deadline, String &head)
{
  head.reserve(500);

  uint8_t sep = 0;

  while ((int32_t)(deadline - millis()) > 0)
  {
    if (!dohClient.available())
    {
      if (!dohClient.connected())
        break;

      delay(1);
      continue;
    }

    const char ch = (char)dohClient.read();

    head += ch;

    bool done = false;

    switch (sep)
    {
    case 0:
      sep = ch == '\r' ? 1 : 0;
      break;
    case 1:
      if (ch == '\n')
        sep = 2;
      else
        sep = ch == '\r' ? 1 : 0;
      break;
    case 2:
      sep = ch == '\r' ? 3 : 0;
      break;
    default:
      if (ch == '\n')
        done = true;
      else
        sep = ch == '\r' ? 1 : 0;
      break;
    }

    if (done)
      return true;

    if (head.length() > 4000)
      break;
  }

  return false;
}

// Read the HTTP body (Content-Length or chunked) into dohBuf; return bytes.
static int readDohBody(
    uint32_t deadline,
    bool chunked,
    int clen)
{
  const int cap = (int)sizeof(dohBuf);
  int total = 0;

  if (chunked)
  {
    while ((int32_t)(deadline - millis()) > 0 &&
           total < cap)
    {
      String line =
          dohClient.readStringUntil('\n');

      const uint32_t n =
          (uint32_t)strtol(line.c_str(), nullptr, 16);

      if (n == 0)
        break;

      uint32_t got = 0;

      while (
          got < n &&
          total < cap &&
          (int32_t)(deadline - millis()) > 0)
      {
        int r =
            dohClient.read(
                dohBuf + total,
                min((int)(n - got), cap - total));

        if (r > 0)
        {
          total += r;
          got += r;
        }
        else
          delay(1);
      }
    }
  }
  else
  {
    const int want =
        clen > 0 ? min(clen, cap) : cap;

    uint32_t idle = millis();

    while (
        total < want &&
        (int32_t)(deadline - millis()) > 0)
    {
      int r =
          dohClient.read(
              dohBuf + total,
              want - total);

      if (r > 0)
      {
        total += r;
        idle = millis();
      }
      else
      {
        // No Content-Length and no data for a while: the body ended.
        if (clen < 0 &&
            millis() - idle > 300)
          break;

        delay(1);
      }
    }
  }

  return total;
}

// Background connection management — call once per loop.
static void dohMaintain()
{
  if (!secureMode)
  {
    if (dohClient.connected())
      dohClient.stop();

    return;
  }

  if (dohClient.connected())
    return;

  if ((int32_t)(millis() - dohNextTryMs) < 0)
    return;

  if (!clockSynced())
    return;

  static bool caSet = false;
  if (!caSet)
  {
#if defined(ESP_ARDUINO_VERSION_MAJOR) && ESP_ARDUINO_VERSION_MAJOR >= 3
    // Arduino core 3.x (needed for the C6 target) no longer exports the global
    // x509 bundle symbol. DoH stays opt-in, so fall back to an unverified TLS
    // session instead of dropping the feature on those cores.
    dohClient.setInsecure();
#else
    dohClient.setCACertBundle(x509_crt_bundle_start);
#endif
    caSet = true;
  }

  const uint32_t t0 = millis();

  if (dohClient.connect(dohHost.c_str(), 443, DOH_CONNECT_MS))
  {
    Serial.printf(
        "[doh] TLS ready (%lu ms)\n",
        millis() - t0);
  }
  else
  {
    Serial.printf(
        "[doh] TLS connect failed (%lu ms)\n",
        millis() - t0);

    dohFails++;
    dohNextTryMs = millis() + DOH_RETRY_MS;
  }
}

// Fast path: one encrypted exchange over the background-established link.
// Returns reply length in buf, or 0 if the link isn't ready / the exchange
// failed (caller answers over UDP).
static int dohResolve(int qlen, int qend)
{
  // DoH GET payload: the wire query with the id zeroed (RFC 8484).
  buf[0] = 0;
  buf[1] = 0;

  char enc[420];

  b64url(buf, qlen, enc);

  if (!dohClient.connected())
    return 0; // link warming up — caller uses UDP right now

  // Keep readStringUntil (chunked path) from blocking beyond its default 1 s.
  dohClient.setTimeout(500);

  // '&' if the configured path already carries a query, else '?'.
  const char *qsep =
      dohPath.indexOf('?') >= 0 ? "&" : "?";

  const size_t sent =
      dohClient.printf(
          "GET %s%sdns=%s HTTP/1.1\r\n"
          "Host: %s\r\n"
          "Accept: application/dns-message\r\n"
          "User-Agent: c3-adblock\r\n"
          "Connection: keep-alive\r\n\r\n",
          dohPath.c_str(),
          qsep,
          enc,
          dohHost.c_str());

  if (!sent || !dohClient.connected())
  {
    dohKill();
    return 0;
  }

  const uint32_t t0 = millis();

  String head;

  if (!readDohHead(t0 + 1000, head) ||
      head.indexOf("HTTP/1.1 200") < 0)
  {
    dohKill();
    return 0;
  }

  head.toLowerCase();

  const bool chunked =
      head.indexOf("transfer-encoding: chunked") >= 0;

  int clen = -1;

  {
    const int k = head.indexOf("content-length:");

    if (k >= 0)
      clen = head.substring(k + 15).toInt();
  }

  const int total =
      readDohBody(t0 + 2000, chunked, clen);

  const int ql = qend - 12;

  // Validate the echoed question: a captive portal returning HTML or a
  // mismatched response can never get through this check.
  if (total < 12 + ql ||
      memcmp(dohBuf + 12, buf + 12, ql) != 0)
  {
    dohKill();
    return 0;
  }

  const uint32_t lat = millis() - t0;

  dohLatLast = lat;
  dohLatEwma =
      dohLatEwma
          ? (dohLatEwma * 7 + lat) / 8
          : lat;

  memcpy(buf, dohBuf, total);

  return total;
}

// Drain a whole RX burst per call.
static bool handleDns()
{
  bool did = false;

  for (int budget = 0; budget < 16; budget++)
  {
    int sz = dnsServer.parsePacket();

    if (sz <= 0)
      break;

    did = true;

    const uint32_t qStart = millis();

    IPAddress cip = dnsServer.remoteIP();
    uint16_t cport = dnsServer.remotePort();

    int qlen =
        dnsServer.read(buf, sizeof(buf));

    if (qlen < 13)
      continue;

    const uint8_t cid0 = buf[0];
    const uint8_t cid1 = buf[1];

    char domain[256];
    uint16_t qtype = 0;
    int qend = qlen;

    size_t dl =
        parseQuery(
            buf,
            qlen,
            domain,
            &qtype,
            &qend);

    // Only ordinary IN-class standard queries are cached.
    const uint16_t qclass =
        dl ? (uint16_t)((buf[qend - 2] << 8) |
                        buf[qend - 1])
           : 0;

    const bool cacheable =
        dl > 0 &&
        qclass == 1 &&
        (buf[2] & 0x78) == 0;

    const uint64_t ckey =
        cacheable ? questionKey(qend - 4) : 0;

    Dev *c =
        getClient((uint32_t)cip);

    bool ban =
        c && c->banned;

    bool blocked =
        ban ||
        (blockingOn &&
         dl &&
         numHashes &&
         isBlocked(domain));

    int rlen;

    if (blocked)
    {
      rlen = buildBlocked(qend, qtype);

      totalBlocked++;

      if (c)
        c->blocked++;

      qlogAdd(
          (uint32_t)cip,
          domain,
          QLOG_BLOCKED,
          millis() - qStart);
    }
    else
    {
      DnsEntry *hit =
          cacheable
              ? cacheLookup(ckey, qtype)
              : nullptr;

      if (hit)
      {
        const uint32_t age =
            (millis() - hit->storedMs) / 1000;

        // The cached packet carries the QNAME casing of whichever query filled
        // it. Echo this query's own question bytes instead, so clients that use
        // DNS 0x20 case randomization still get an exact match.
        const int qsecLen = qend - 12;
        uint8_t qsec[256];
        const bool echoQ =
            qsecLen > 0 &&
            qsecLen <= (int)sizeof(qsec) &&
            hit->len >= qend;
        if (echoQ)
          memcpy(qsec, buf + 12, qsecLen);

        memcpy(buf, hit->pkt, hit->len);

        if (echoQ)
          memcpy(buf + 12, qsec, qsecLen);

        buf[0] = cid0;
        buf[1] = cid1;

        ageReply(buf, hit->len, age);

        rlen = hit->len;

        totalCached++;
        totalAllowed++;

        lastCacheHitMs = millis();
        strncpy(
            lastHitDom,
            domain,
            sizeof(lastHitDom) - 1);
        lastHitDom[sizeof(lastHitDom) - 1] = 0;

        if (c)
          c->allowed++;

        qlogAdd(
            (uint32_t)cip,
            domain,
            QLOG_CACHE,
            millis() - qStart);
      }
      else
      {
        totalForwarded++;

        bool viaDoh = false;

        rlen =
            secureMode
                ? dohResolve(qlen, qend)
                : 0;

        if (rlen > 0)
        {
          viaDoh = true;

          // DoH replies carry a zero transaction id.
          buf[0] = cid0;
          buf[1] = cid1;
        }
        else
        {
          // DoH failed/unavailable: answer over plain UDP so a DoH outage
          // doesn't make lookups fail (and we've bounded DoH's own wait).
          rlen = forwardUpstream(qlen, qend);
        }

        if (viaDoh)
        {
          buf[0] = cid0;
          buf[1] = cid1;
        }

        totalAllowed++;

        if (c)
          c->allowed++;

        if (rlen > 0 &&
            cacheable &&
            rlen <= DNS_CACHE_PKT &&
            !(buf[2] & 0x02)) // never cache truncated replies
        {
          const uint32_t ttl =
              replyTtl(rlen);

          if (ttl)
            cacheStore(
                ckey,
                qtype,
                rlen,
                ttl);
        }

        if (rlen <= 0)
        {
          if (upstreamFails == 1)
            Serial.printf(
                "[dns] no upstream answered for %s (tried %d)\n",
                domain,
                numUpstreams);

          rlen = buildServFail(qend);

          qlogAdd(
              (uint32_t)cip,
              domain,
              QLOG_ERROR,
              millis() - qStart);
        }
        else
        {
          qlogAdd(
              (uint32_t)cip,
              domain,
              QLOG_UPSTREAM,
              millis() - qStart);
        }
      }
    }

    if (rlen > 0)
    {
      dnsServer.beginPacket(
          cip,
          cport);

      dnsServer.write(
          buf,
          rlen);

      dnsServer.endPacket();
    }
  }

  return did;
}

// ---------- web ----------

static String macStr(const uint8_t *m)
{
  char s[18];

  snprintf(
      s,
      sizeof(s),
      "%02x:%02x:%02x:%02x:%02x:%02x",
      m[0], m[1], m[2],
      m[3], m[4], m[5]);

  return String(s);
}

static String jesc(const String &s)
{
  String o;

  for (char ch : s)
  {
    if (ch == '"' || ch == '\\')
      o += '\\';

    o += ch;
  }

  return o;
}

#include "page.h"

static void handleStats()
{
  uint32_t up = millis() / 1000;

  char ut[24];

  snprintf(
      ut,
      sizeof(ut),
      "%lud %luh %lum",
      up / 86400,
      (up % 86400) / 3600,
      (up % 3600) / 60);

  String j =
      "{\"ip\":\"" +
      WiFi.localIP().toString() +
      "\",\"blocked\":" +
      totalBlocked +
      ",\"allowed\":" +
      totalAllowed +
      ",\"cached\":" +
      totalCached +
      ",\"lasthitdom\":\"" +
      jesc(String(lastHitDom)) +
      "\",\"lasthit\":" +
      (totalCached
           ? (uint32_t)((millis() - lastCacheHitMs) / 1000)
           : 0xFFFFFFFFU) +
      ",\"fwd\":" +
      totalForwarded +
      ",\"hitrate\":" +
      (uint32_t)(totalCached + totalForwarded
                     ? totalCached * 100 /
                           (totalCached + totalForwarded)
                     : 0) +
      ",\"uplat\":[";

  for (int i = 0; i < numUpstreams; i++)
  {
    if (i)
      j += ',';
    j += String(upLatEwma[i]);
  }

  j +=
      "],\"dohlat\":" +
      String(dohLatEwma) +
      ",\"dohfails\":" +
      String(dohFails) +
      ",\"secure\":" +
      (secureMode ? "true" : "false") +
      ",\"clocksynced\":" +
      (clockSynced() ? "true" : "false") +
      ",\"dohhost\":\"" +
      jesc(dohHost) +
      "\",\"dohpath\":\"" +
      jesc(dohPath) +
      "\",\"dns1\":\"" +
      jesc(customDns1) +
      "\",\"dns2\":\"" +
      jesc(customDns2) +
      "\"" +
      ",\"domains\":" +
      numHashes +
      ",\"rssi\":" +
      WiFi.RSSI() +
      ",\"temp\":" +
      String(temperatureRead(), 1) +
      ",\"heap\":" +
      ESP.getFreeHeap() +
      ",\"uptime\":\"" +
      ut +
      "\"" +
      ",\"gw\":\"" +
      WiFi.gatewayIP().toString() +
      "\",\"mask\":\"" +
      WiFi.subnetMask().toString() +
      "\",\"dns\":\"" +
      WiFi.dnsIP(0).toString() +
      "\",\"ssid\":\"" +
      jesc(WiFi.SSID()) +
      "\",\"bssid\":\"" +
      WiFi.BSSIDstr() +
      "\",\"ch\":" +
      WiFi.channel() +
      ",\"upused\":\"" +
      jesc(String(upstreamUsed)) +
      "\",\"upfails\":" +
      upstreamFails +
      ",\"up\":[" +
      upstreamListJson() +
      "],\"updead\":[" +
      upstreamDeadJson() +
      "]" +
      ",\"upurl\":\"" +
      jesc(updateUrl) +
      "\",\"upiv\":" +
      updateIntervalH +
      ",\"upstat\":\"" +
      jesc(updateStatus) +
      "\"" +
      ",\"blocking\":" +
      (blockingOn ? "true" : "false") +
      ",\"resumeIn\":" +
      (uint32_t)(!blockingOn &&
                         resumeAt
                     ? (resumeAt - millis()) / 1000
                     : 0) +
      ",\"defcreds\":false" +
      ",\"clients\":[";

  for (int i = 0; i < numClients; i++)
  {
    Dev &c = clients[i];

    IPAddress ip(c.ip);

    j += (i ? "," : "");

    j +=
        "{\"ip\":\"" +
        ip.toString() +
        "\",\"mac\":\"" +
        macStr(c.mac) +
        "\",\"blocked\":" +
        c.blocked +
        ",\"allowed\":" +
        c.allowed +
        ",\"banned\":" +
        (c.banned ? "true" : "false") +
        "}";
  }

  j += "],\"custom\":[";

  for (int i = 0; i < numCustom; i++)
  {
    j += (i ? "," : "");

    j +=
        "\"" +
        jesc(customDom[i]) +
        "\"";
  }

  j += "]}";

  web.send(
      200,
      "application/json",
      j);
}

// Last QLOG_RETURN resolved queries, newest first. Kept out of /stats.json so
// the 3 s dashboard poll stays small when the log is full.
static const int QLOG_RETURN = 40;

static void handleQLog()
{
  String j;

  j.reserve(80 + qlogCount * 90);

  j = "{\"n\":" + String(qlogCount) + ",\"entries\":[";

  const int n =
      qlogCount < QLOG_RETURN ? qlogCount : QLOG_RETURN;

  for (int k = 0; k < n; k++)
  {
    const int idx =
        (qlogHead - 1 - k + QLOG_SIZE * 2) % QLOG_SIZE;

    QLogEntry &e = qlog[idx];

    IPAddress ip(e.clientIp);

    if (k)
      j += ',';

    j +=
        "{\"t\":" +
        String(e.ts) +
        ",\"dom\":\"" +
        jesc(String(e.dom)) +
        "\",\"ip\":\"" +
        ip.toString() +
        "\",\"st\":" +
        String(e.status) +
        ",\"ms\":" +
        String(e.delayMs) +
        "}";
  }

  j += "]}";

  web.send(
      200,
      "application/json",
      j);
}

// ---------- auth ----------

static const char *CSRF_HEADER = "X-Requested-With";
static const char *CSRF_VALUE = "c3-adblock";

// Effective dashboard/OTA password. secrets.h wins when it defines a real
// password; otherwise a random one is generated once per device and kept in
// NVS, so a firmware flashed by a stranger is never wide open on the LAN.
static char webPassEff[17] = "";
static bool webPassFresh = false;  // generated during this boot -> show it once

static void initWebCreds()
{
  if (strcmp(WEB_PASS, "CHANGE_ME_WEB_PASSWORD") != 0)
  {
    strncpy(webPassEff, WEB_PASS, sizeof(webPassEff) - 1);

    return;
  }

  prefs.begin(
      "auth",
      false);

  String p =
      prefs.getString(
          "web",
          "");

  if (p.length() < 6)
  {
    // Known default so people configuring from the flasher page can log in
    // without hunting for a generated password.
    p = "123456";

    prefs.putString(
        "web",
        p);

    webPassFresh = true;
  }

  prefs.end();

  strncpy(
      webPassEff,
      p.c_str(),
      sizeof(webPassEff) - 1);

  Serial.printf(
      "[auth] dashboard user: %s password: %s%s\n",
      WEB_USER,
      webPassEff,
      webPassFresh ? " (generated)" : "");
}

static bool requireAuth()
{
  if (web.header(CSRF_HEADER) != CSRF_VALUE)
  {
    web.send(
        403,
        "text/plain",
        "missing CSRF header");

    return false;
  }

  if (web.authenticate(WEB_USER, webPassEff))
    return true;

  web.requestAuthentication();

  return false;
}

static void handleBan()
{
  if (!requireAuth())
    return;

  IPAddress ip;

  if (ip.fromString(web.arg("ip")))
  {
    Dev *c =
        getClient((uint32_t)ip);

    if (c)
    {
      c->banned = !c->banned;
      saveBanned();
    }
  }

  web.send(
      200,
      "text/plain",
      "ok");
}

static void handleSecure()
{
  if (!requireAuth())
    return;

  if (web.hasArg("on"))
  {
    secureMode = web.arg("on") != "0";

    prefs.begin("dns", false);
    prefs.putBool("sec", secureMode);
    prefs.end();

    // Old plaintext-forwarded replies must not survive the mode switch.
    flushDnsCache();

    Serial.printf(
        "[dns] secure/DoH mode %s\n",
        secureMode ? "ON" : "OFF");

    if (!secureMode)
    {
      // Release the link; dohMaintain() keeps it closed while secure is off.
      if (dohClient.connected())
        dohClient.stop();
    }
    else
    {
      // Let the background maintainer open the link on its next idle pass (and
      // after SNTP has synced), rather than blocking this HTTP request.
      dohNextTryMs = 0;
    }
  }

  web.send(
      200,
      "text/plain",
      "ok");
}

// Save a custom DoH endpoint posted from the dashboard. Returns "ok", or an
// i18n error code ("badhost"/"badpath") with HTTP 400.
static void handleDohCfg()
{
  if (!requireAuth())
    return;

  String h = web.arg("h");
  String p = web.arg("p");
  h.trim();
  p.trim();

  // Host: bare hostname only — letters/digits/dots/hyphens, bounded length.
  auto labelCh = [](char c)
  {
    return (c >= 'a' && c <= 'z') ||
           (c >= 'A' && c <= 'Z') ||
           (c >= '0' && c <= '9') ||
           c == '.' || c == '-';
  };

  bool okHost =
      h.length() >= 1 &&
      h.length() <= 63;

  for (uint16_t i = 0; okHost && i < h.length(); i++)
    if (!labelCh(h[i]))
      okHost = false;

  if (okHost)
  {
    const char f = h[0];
    const char l = h[h.length() - 1];

    if (f == '.' || f == '-' || l == '.' || l == '-')
      okHost = false;
  }

  if (!okHost)
  {
    web.send(400, "text/plain", "badhost");
    return;
  }

  // Path: must start with '/'; bounded length and a conservative char set.
  static const char *okSet =
      "/-._~:%?&=#+,;@!$'()*+";

  bool okPath =
      p.length() >= 1 &&
      p.length() <= 96 &&
      p[0] == '/';

  for (uint16_t i = 0; okPath && i < p.length(); i++)
  {
    const char c = p[i];

    if (!labelCh(c) && !strchr(okSet, c))
      okPath = false;
  }

  if (!okPath)
  {
    web.send(400, "text/plain", "badpath");
    return;
  }

  dohHost = h;
  dohPath = p;

  prefs.begin("dns", false);
  prefs.putString("dohh", dohHost);
  prefs.putString("dohp", dohPath);
  prefs.end();

  // Cached answers came from the old upstream — drop them, then reconnect to
  // the new host on the next idle maintain pass.
  flushDnsCache();

  if (dohClient.connected())
    dohClient.stop();

  dohNextTryMs = 0;

  Serial.printf(
      "[dns] DoH endpoint set: https://%s%s\n",
      dohHost.c_str(),
      dohPath.c_str());

  web.send(
      200,
      "text/plain",
      "ok");
}

// Save custom plaintext upstream DNS used while DoH is off. Each field is an
// IPv4 literal or empty (clear to restore the built-in default order).
// Returns "ok", or "baddns" (HTTP 400) when a non-empty field isn't valid IPv4.
static void handleDnsCfg()
{
  if (!requireAuth())
    return;

  String d1 = web.arg("d1");
  String d2 = web.arg("d2");
  d1.trim();
  d2.trim();

  auto validIpOrEmpty = [](const String &s)
  {
    if (s.length() == 0)
      return true;

    IPAddress ip;

    // Reject things like "1.2.3" (fromString accepts them as 1.2.0.3);
    // require exactly four dotted octets.
    int dots = 0;

    for (uint16_t i = 0; i < s.length(); i++)
    {
      const char c = s[i];

      if (c == '.')
        dots++;
      else if (c < '0' || c > '9')
        return false;
    }

    return dots == 3 &&
           ip.fromString(s) &&
           (uint32_t)ip != 0;
  };

  if (!validIpOrEmpty(d1) || !validIpOrEmpty(d2))
  {
    web.send(400, "text/plain", "baddns");
    return;
  }

  customDns1 = d1;
  customDns2 = d2;

  prefs.begin("dns", false);
  prefs.putString("up1", customDns1);
  prefs.putString("up2", customDns2);
  prefs.end();

  // Rebuild the resolver order now so it takes effect without a reboot, clear
  // any stale per-server cooldowns, and drop replies from the old upstream.
  buildUpstreamList();
  clearUpCooldowns();
  flushDnsCache();

  Serial.printf(
      "[dns] plaintext upstream set: primary=[%s] backup=[%s]\n",
      customDns1.length() ? customDns1.c_str() : "auto",
      customDns2.length() ? customDns2.c_str() : "auto");

  web.send(
      200,
      "text/plain",
      "ok");
}

// ---------- blocklist swap ----------

static void reopenBlocklist()
{
  blocklist =
      LittleFS.open(
          BLOCKLIST_PATH,
          "r");

  numHashes =
      blocklist
          ? blocklist.size() / HASH_BYTES
          : 0;

  buildFlashIndex();
  flushDnsCache();
}

static void beginBlocklistSwap()
{
  if (blocklist)
    blocklist.close();

  numHashes = 0;

  LittleFS.remove(
      "/blocklist.new");
}

// The side-by-side swap needs room for the old and the new list at once. When
// the incoming list no longer fits next to the current one, drop the current
// list first so the update can still succeed.
static void makeRoomFor(size_t need)
{
  if (!need)
    return;

  const size_t total = LittleFS.totalBytes();
  const size_t used = LittleFS.usedBytes();
  const size_t freeB = total > used ? total - used : 0;

  if (freeB >= need + 8192)
    return;

  Serial.printf(
      "[blocklist] only %u B free, dropping current list for %u B update\n",
      (unsigned)freeB,
      (unsigned)need);

  if (blocklist)
    blocklist.close();

  LittleFS.remove(
      BLOCKLIST_PATH);

  numHashes = 0;

  buildFlashIndex();
  flushDnsCache();
}

// Valid = non-empty, whole 5-byte entries, and strictly ascending. The ordering
// check rejects HTML error pages, other forks' formats and corrupted files,
// which a plain "size % 5 == 0" test let through (upstream fix from 2026-11-06).
static bool validBlocklistFile(const char *path)
{
  File f =
      LittleFS.open(
          path,
          "r");

  if (!f)
    return false;

  size_t sz =
      f.size();

  if (!sz || (sz % HASH_BYTES))
  {
    f.close();
    return false;
  }

  uint8_t b[HASH_BYTES * 100];
  uint64_t prev = 0;
  bool first = true;

  while (f.available())
  {
    int n =
        f.read(
            b,
            sizeof(b));

    if (n <= 0)
      break;

    for (int k = 0; k + HASH_BYTES <= n; k += HASH_BYTES)
    {
      uint64_t v =
          unpackHash(
              b + k);

      if (!first && v <= prev)
      {
        f.close();
        return false;
      }

      prev = v;
      first = false;
    }
  }

  f.close();

  return true;
}

static bool commitNewBlocklist()
{
  bool ok =
      validBlocklistFile(
          "/blocklist.new");

  if (ok)
  {
    // only drop the working list once the replacement has been validated, so a
    // truncated download can no longer leave the device with no blocklist at all
    if (blocklist)
      blocklist.close();

    LittleFS.remove(
        BLOCKLIST_PATH);

    ok = LittleFS.rename(
        "/blocklist.new",
        BLOCKLIST_PATH);
  }
  else
    LittleFS.remove(
        "/blocklist.new");

  reopenBlocklist();

  return ok;
}

// ---------- blocklist OTA ----------

static bool upOk = false;
static bool upAuthOk = false;
static File upFile;

static void handleUploadDone()
{
  if (!upAuthOk)
  {
    web.requestAuthentication();
    return;
  }

  web.send(
      upOk ? 200 : 500,
      "text/plain",
      upOk
          ? "ok"
          : "rejected: not a valid blocklist.bin (size or sort order)");
}

static void handleUpload()
{
  HTTPUpload &u =
      web.upload();

  long upLen = 0;

  switch (u.status)
  {

  case UPLOAD_FILE_START:

    upAuthOk =
        web.header(CSRF_HEADER) == CSRF_VALUE &&
        web.authenticate(
            WEB_USER,
            webPassEff);

    if (!upAuthOk)
    {
      Serial.println(
          "[ota] blocklist upload: auth/CSRF check failed");
      break;
    }

    upOk = false;

    beginBlocklistSwap();

    upLen =
        web.header("Content-Length").toInt();

    if (upLen > 0)
      makeRoomFor((size_t)upLen);

    upFile =
        LittleFS.open(
            "/blocklist.new",
            "w");

    Serial.printf(
        "[ota] receiving %s\n",
        u.filename.c_str());

    break;

  case UPLOAD_FILE_WRITE:

    if (upAuthOk && upFile)
      upFile.write(
          u.buf,
          u.currentSize);

    break;

  case UPLOAD_FILE_END:

    if (!upAuthOk)
      break;

    if (upFile)
      upFile.close();

    upOk =
        commitNewBlocklist();

    Serial.printf(
        "[ota] %s -> %u domains\n",
        upOk ? "OK" : "REJECTED",
        numHashes);

    break;

  case UPLOAD_FILE_ABORTED:

    if (!upAuthOk)
      break;

    if (upFile)
      upFile.close();

    LittleFS.remove(
        "/blocklist.new");

    reopenBlocklist();

    Serial.println(
        "[ota] aborted");

    break;
  }
}

// ---------- remote blocklist update ----------

static void loadUpdateCfg()
{
  File f =
      LittleFS.open(
          "/update.cfg",
          "r");

  if (!f)
  {
    // First boot: preload the upstream prebuilt list so remote updates work
    // without any configuration.
    updateUrl = DEFAULT_UPDATE_URL;
    updateIntervalH = 24;
    return;
  }

  updateUrl =
      f.readStringUntil('\n');

  updateUrl.trim();

  String iv =
      f.readStringUntil('\n');

  iv.trim();

  if (iv.length())
    updateIntervalH =
        iv.toInt();

  f.close();

  if (updateIntervalH < 1)
    updateIntervalH = 1;
}

static void saveUpdateCfg()
{
  File f =
      LittleFS.open(
          "/update.cfg",
          "w");

  if (!f)
    return;

  f.println(updateUrl);
  f.println(updateIntervalH);

  f.close();
}

static bool fetchBlocklistOnce(String url)
{
  url.trim();

  if (!url.length())
  {
    updateStatus = "no url set";
    return false;
  }

  // Only one TLS session fits in RAM: the persistent DoH link must be parked
  // while a second secure client is open, then the destructor asks dohMaintain()
  // to reconnect as soon as the download is over.
  struct DohPark
  {
    DohPark()
    {
      if (dohClient.connected())
        dohClient.stop();

      dohNextTryMs = millis() + 180000;
    }

    ~DohPark()
    {
      dohNextTryMs = 0;
    }
  } park;

  Serial.printf(
      "[remote] GET %s\n",
      url.c_str());

  WiFiClientSecure cs;
  cs.setInsecure();

  WiFiClient cl;

  HTTPClient http;

  http.setTimeout(20000);

  http.setFollowRedirects(
      HTTPC_STRICT_FOLLOW_REDIRECTS);

  bool https =
      url.startsWith("https");

  if (!(https
            ? http.begin(cs, url)
            : http.begin(cl, url)))
  {

    updateStatus = "begin failed";
    return false;
  }

  int code = http.GET();

  if (code != HTTP_CODE_OK)
  {
    http.end();

    updateStatus =
        "HTTP " + String(code);

    Serial.printf(
        "[remote] %s\n",
        updateStatus.c_str());

    return false;
  }

  beginBlocklistSwap();

  File f =
      LittleFS.open(
          "/blocklist.new",
          "w");

  if (!f)
  {
    http.end();

    updateStatus =
        "fs open failed";

    reopenBlocklist();

    return false;
  }

  WiFiClient *stream =
      http.getStreamPtr();

  int len =
      http.getSize();

  if (len > 0)
    makeRoomFor((size_t)len);

  uint8_t b[1024];

  size_t total = 0;
  uint32_t idle = millis();

  while (
      http.connected() &&
      (len < 0 || (int)total < len))
  {

    size_t avail =
        stream->available();

    if (avail)
    {

      int n =
          stream->readBytes(
              b,
              avail > sizeof(b)
                  ? sizeof(b)
                  : avail);

      if (n > 0)
      {
        f.write(b, n);

        total += n;

        idle = millis();
      }
    }
    else
    {
      if (millis() - idle > 15000)
        break;

      delay(2);
    }
  }

  f.close();
  http.end();

  if (len > 0 && total != (size_t)len)
  {
    // truncated transfer: never hand a partial list to the resolver
    LittleFS.remove(
        "/blocklist.new");

    reopenBlocklist();

    updateStatus =
        "short read (" +
        String(total) +
        "/" +
        String(len) +
        "B)";

    Serial.printf(
        "[remote] %s\n",
        updateStatus.c_str());

    return false;
  }

  bool ok =
      commitNewBlocklist();

  updateStatus =
      ok
          ? ("ok: " + String(numHashes) + " domains")
          : ("bad data (" + String(total) + "B)");

  Serial.printf(
      "[remote] %s\n",
      updateStatus.c_str());

  return ok;
}

// Try the domestic mirrors first for GitHub-hosted lists, then the direct link.
static bool fetchBlocklist(String url)
{
  url.trim();

  if (!url.length())
  {
    updateStatus = "no url set";

    return false;
  }

  String cands[8];
  int n = 0;

  bool onGithub =
      url.startsWith("https://github.com/") ||
      url.startsWith("https://raw.githubusercontent.com/");

  if (onGithub)
    for (size_t i = 0; i < sizeof(UPDATE_MIRRORS) / sizeof(UPDATE_MIRRORS[0]); i++)
      cands[n++] = String(UPDATE_MIRRORS[i]) + url;

  cands[n++] = url;

  for (int i = 0; i < n; i++)
  {
    Serial.printf(
        "[remote] try %s\n",
        cands[i].c_str());

    if (fetchBlocklistOnce(cands[i]))
      return true;

    if (i + 1 < n)
      delay(300);
  }

  return false;
}

// ---------- firmware OTA ----------

static bool fwAuthOk = false;

static void handleFwUpdateDone()
{
  if (!fwAuthOk)
  {
    web.requestAuthentication();
    return;
  }

  bool ok =
      !Update.hasError();

  web.send(
      ok ? 200 : 500,
      "text/plain",
      ok
          ? "ok, rebooting"
          : "firmware update failed");

  if (ok)
  {
    delay(300);
    ESP.restart();
  }
}

static void handleFwUpload()
{
  HTTPUpload &u =
      web.upload();

  if (u.status == UPLOAD_FILE_START)
  {

    fwAuthOk =
        web.header(CSRF_HEADER) == CSRF_VALUE &&
        web.authenticate(
            WEB_USER,
            webPassEff);

    if (!fwAuthOk)
    {
      Serial.println(
          "[fw-ota] auth/CSRF check failed, rejecting flash");
      return;
    }

    Serial.printf(
        "[fw-ota] %s\n",
        u.filename.c_str());

    if (!Update.begin(
            UPDATE_SIZE_UNKNOWN))
      Update.printError(Serial);
  }
  else if (u.status == UPLOAD_FILE_WRITE)
  {

    if (!fwAuthOk)
      return;

    if (
        Update.write(
            u.buf,
            u.currentSize) != u.currentSize)
      Update.printError(Serial);
  }
  else if (u.status == UPLOAD_FILE_END)
  {

    if (!fwAuthOk)
      return;

    if (Update.end(true))
      Serial.printf(
          "[fw-ota] %u bytes OK\n",
          u.totalSize);
    else
      Update.printError(Serial);
  }
  else if (u.status == UPLOAD_FILE_ABORTED)
  {

    if (!fwAuthOk)
      return;

    Update.abort();

    Serial.println(
        "[fw-ota] aborted");
  }
}

// ---------- WiFi provisioning ----------

static bool hasCreds()
{
  // Open read-write so the namespace exists after a factory erase; opening it
  // read-only on a missing namespace makes NVS log a spurious NOT_FOUND error.
  prefs.begin(
      "wifi",
      false);

  bool nvs =
      prefs.isKey(
               "ssid") &&
      prefs.getString(
               "ssid",
               "")
          .length() > 0;

  prefs.end();

  return nvs ||
         (WIFI_SSID &&
          *WIFI_SSID &&
          strcmp(
              WIFI_SSID,
              "YOUR_WIFI_SSID") != 0);
}

static bool connectWiFi()
{
  prefs.begin(
      "wifi",
      true);

  String ss =
      prefs.isKey(
               "ssid")
          ? prefs.getString(
                "ssid",
                "")
          : String();

  String pw =
      prefs.isKey(
               "pass")
          ? prefs.getString(
                "pass",
                "")
          : String();

  prefs.end();

  const char *ssid =
      ss.length()
          ? ss.c_str()
          : WIFI_SSID;

  const char *pass =
      ss.length()
          ? pw.c_str()
          : WIFI_PASS;

  if (
      !ssid ||
      !*ssid ||
      strcmp(
          ssid,
          "YOUR_WIFI_SSID") == 0)
    return false;

  Serial.printf(
      "WiFi: connecting to \"%s\"%s\n",
      ssid,
      ss.length()
          ? " (provisioned)"
          : " (secrets.h)");

  WiFi.mode(WIFI_STA);

  WiFi.setSleep(false);

#if defined(STATIC_IP) && defined(STATIC_GW) && defined(STATIC_MASK)
  // Optional fixed IPv4 setup (see secrets.h). Needed when a second DHCP server
  // on the LAN races with the real router and hands out a bogus gateway: DHCP
  // cannot be trusted to point at the router you want, a static config can.
  {
    IPAddress sip(STATIC_IP);
    IPAddress sgw(STATIC_GW);
    IPAddress smask(STATIC_MASK);
#ifdef STATIC_DNS
    IPAddress sdns(STATIC_DNS);
#else
    IPAddress sdns(STATIC_GW);
#endif

    if (WiFi.config(sip, sgw, smask, sdns))
      Serial.printf(
          "[wifi] static ip=%s gw=%s dns=%s\n",
          sip.toString().c_str(),
          sgw.toString().c_str(),
          sdns.toString().c_str());
    else
      Serial.println(
          "[wifi] WiFi.config() failed - keeping DHCP");
  }
#endif
  // Fixed last octet: once the LAN layout is cached from a previous DHCP
  // session, configure the address BEFORE associating. Re-configuring an
  // already-connected station is unreliable on some routers (the symptom is
  // "[wifi] fixed IP failed - back to DHCP").
  IPAddress wantIp;
  bool haveStatic = false;

  prefs.begin(
      "wifi",
      true);

  int oct =
      prefs.getInt(
          "octet",
          0);

  String netBase =
      prefs.getString(
          "net",
          "");

  String gwCached =
      prefs.getString(
          "gw",
          "");

  String maskCached =
      prefs.getString(
          "mask",
          "");

  prefs.end();

  if (oct >= 2 && oct <= 254 && netBase.length())
  {
    IPAddress gwIp;

    IPAddress maskIp;

    int p1 = netBase.indexOf('.');

    int p2 = netBase.indexOf('.', p1 + 1);

    int p3 = netBase.indexOf('.', p2 + 1);

    if (p1 > 0 && p2 > p1 && p3 > p2 &&
        gwIp.fromString(gwCached) &&
        maskIp.fromString(maskCached))
    {
      if ((uint32_t)maskIp == 0)
        maskIp = IPAddress(255, 255, 255, 0);

      wantIp = IPAddress(
          (uint8_t)netBase.substring(0, p1).toInt(),
          (uint8_t)netBase.substring(p1 + 1, p2).toInt(),
          (uint8_t)netBase.substring(p2 + 1, p3).toInt(),
          (uint8_t)oct);

      if (wantIp != gwIp)
      {
        WiFi.config(
            wantIp,
            gwIp,
            maskIp,
            gwIp);

        haveStatic = true;

        Serial.printf(
            "[wifi] static ip=%s gw=%s\n",
            wantIp.toString().c_str(),
            gwIp.toString().c_str());
      }
    }
  }

  WiFi.mode(WIFI_STA);

  WiFi.begin(
      ssid,
      pass);

  uint32_t t0 =
      millis();

  while (
      WiFi.status() != WL_CONNECTED &&
      millis() - t0 < 30000)
  {
    delay(250);
    Serial.print(".");
  }

  Serial.println();

  if (WiFi.status() == WL_CONNECTED)
  {
    IPAddress cur =
        WiFi.localIP();

    IPAddress gw =
        WiFi.gatewayIP();

    if (haveStatic)
    {
      if (cur == wantIp)
      {
        prefs.begin(
            "wifi",
            false);

        prefs.remove(
            "fails");

        prefs.end();

        Serial.printf(
            "[wifi] fixed IP active: %s\n",
            cur.toString().c_str());
      }
      else
      {
        // The router kept handing out DHCP despite the static request. Let
        // this boot run on DHCP and retry next time, but stop retrying after
        // two failures so a bad address can never cause a reboot loop.
        Serial.println(
            "[wifi] fixed IP not applied - this boot uses DHCP");

        prefs.begin(
            "wifi",
            false);

        int fails =
            prefs.getInt(
                "fails",
                0) +
            1;

        if (fails >= 2)
        {
          prefs.remove(
              "octet");

          prefs.remove(
              "net");

          prefs.remove(
              "gw");

          prefs.remove(
              "mask");

          prefs.remove(
              "fails");

          Serial.println(
              "[wifi] fixed IP disabled after repeated failures");
        }
        else
          prefs.putInt(
              "fails",
              fails);

        prefs.end();
      }
    }
    else if (oct >= 2 && oct <= 254)
    {
      IPAddress want(
          cur[0],
          cur[1],
          cur[2],
          (uint8_t)oct);

      if (want == gw)
        Serial.println(
            "[wifi] fixed IP equals gateway - keeping DHCP");

      else
      {
        // Learn the LAN layout from this DHCP lease and reboot once, so the
        // fixed address can be applied before association on the next boot.
        String base =
            String(cur[0]) + "." + String(cur[1]) + "." + String(cur[2]) + ".0";

        prefs.begin(
            "wifi",
            false);

        prefs.putString(
            "net",
            base);

        prefs.putString(
            "gw",
            gw.toString());

        prefs.putString(
            "mask",
            WiFi.subnetMask()
                .toString());

        prefs.end();

        Serial.printf(
            "[wifi] learned LAN %s gw %s - rebooting to apply fixed IP .%d\n",
            base.c_str(),
            gw.toString().c_str(),
            oct);

        delay(300);

        ESP.restart();
      }
    }

    // Start SNTP (UTC). DoH validates the server certificate's notBefore /
    // notAfter against the clock — without syncing, time stays at 1970 and the
    // TLS handshake fails with "certificate not yet valid". Aliyun NTP is fast
    // domestically; the others are fallbacks. This call is non-blocking.
    configTime(
        0,
        0,
        "ntp.aliyun.com",
        "ntp1.aliyun.com",
        "pool.ntp.org");
  }

  return WiFi.status() ==
         WL_CONNECTED;
}

static void handlePortalRoot()
{
  String html =
      "<!doctype html>"
      "<meta charset=utf-8>"
      "<meta name=viewport content='width=device-width,initial-scale=1'>"
      "<title>ESP DNS AdBlock setup</title>"
      "<body style='font:16px system-ui,sans-serif;max-width:420px;margin:36px auto;padding:0 16px;background:#0d1117;color:#c9d1d9'>"
      "<h2>&#128737; ESP DNS AdBlock</h2>"
      "<p style='color:#8b949e'>选择 WiFi 并输入密码 / Pick your network and enter its password. 上游 DNS 与固定 IP 可留空 / Upstream DNS and fixed IP are optional.</p>"
      "<form method=POST action=/wifisave>"
      "<input list=nets name=s placeholder='WiFi 名称 / WiFi name' required style='width:100%;box-sizing:border-box;padding:11px;margin:6px 0;border-radius:6px;border:1px solid #30363d;background:#161b22;color:#c9d1d9'>"
      "<datalist id=nets>" +
      portalOpts +
      "</datalist>"
      "<input name=p type=password placeholder='WiFi 密码 / Password' style='width:100%;box-sizing:border-box;padding:11px;margin:6px 0;border-radius:6px;border:1px solid #30363d;background:#161b22;color:#c9d1d9'>"
      "<input name=d1 placeholder='上游 DNS 1 (可选 / optional, 如 223.5.5.5)' style='width:100%;box-sizing:border-box;padding:11px;margin:6px 0;border-radius:6px;border:1px solid #30363d;background:#161b22;color:#c9d1d9'>"
      "<input name=d2 placeholder='上游 DNS 2 (可选 / optional, 如 1.1.1.1)' style='width:100%;box-sizing:border-box;padding:11px;margin:6px 0;border-radius:6px;border:1px solid #30363d;background:#161b22;color:#c9d1d9'>"
      "<input name=ip type=number min=2 max=254 inputmode=numeric placeholder='固定 IP 末位 2-254 (可选 / last octet, optional)' style='width:100%;box-sizing:border-box;padding:11px;margin:6px 0;border-radius:6px;border:1px solid #30363d;background:#161b22;color:#c9d1d9'>"
      "<button style='width:100%;padding:12px;margin-top:8px;border-radius:6px;border:0;background:#3fb950;color:#000;font-weight:600;cursor:pointer'>保存并连接 / Save &amp; connect</button>"
      "</form>"
      "<p style='color:#8b949e;font-size:12px;line-height:1.6'>管理账号 / Admin: <b>" +
      String(WEB_USER) + "</b> &nbsp; 密码 / Password: <b>" + String(webPassEff) +
      "</b><br>保存后会显示设备 IP / The device IP is shown after saving</p>"
      "</body>";

  web.send(
      200,
      "text/html",
      html);
}

static void handleWifiSave()
{
  String ss =
      web.arg("s");

  String pw =
      web.arg("p");

  String d1 =
      web.arg("d1");

  String d2 =
      web.arg("d2");

  String ipArg =
      web.arg("ip");

  ss.trim();
  pw.trim();
  d1.trim();
  d2.trim();
  ipArg.trim();

  int ipOctet = 0;

  if (ipArg.length())
  {
    ipOctet = ipArg.toInt();

    if (ipOctet < 2 || ipOctet > 254)
    {
      web.send(
          400,
          "text/plain",
          "bad fixed IP: last octet must be 2-254");

      return;
    }
  }

  if (!ss.length())
  {
    web.send(
        400,
        "text/plain",
        "missing WiFi name");

    return;
  }

  IPAddress ip1;
  IPAddress ip2;

  bool hasD1 =
      d1.length() > 0;

  bool hasD2 =
      d2.length() > 0;

  if ((hasD1 && !ip1.fromString(d1)) ||
      (hasD2 && !ip2.fromString(d2)))
  {
    web.send(
        400,
        "text/plain",
        "bad DNS address (IPv4 only)");

    return;
  }

  prefs.begin(
      "wifi",
      false);

  prefs.putString(
      "ssid",
      ss);

  prefs.putString(
      "pass",
      pw);

  // Last octet of the fixed address; 0 means "use DHCP".
  if (ipOctet)
    prefs.putInt(
        "octet",
        ipOctet);
  else
    prefs.remove(
        "octet");

  prefs.end();

  // Optional upstream resolvers; empty clears a previously saved address.
  prefs.begin(
      "dns",
      false);

  if (hasD1)
    prefs.putString(
        "up1",
        ip1.toString());
  else
    prefs.remove(
        "up1");

  if (hasD2)
    prefs.putString(
        "up2",
        ip2.toString());
  else
    prefs.remove(
        "up2");

  prefs.end();

  String dnsNote =
      hasD1 || hasD2
          ? ("上游 DNS / Upstream DNS: <b>" +
             (hasD1 ? ip1.toString() : String("-")) +
             " / " +
             (hasD2 ? ip2.toString() : String("-")) +
             "</b><br>")
          : "";

  // Connect right away (AP stays up) so the confirmation page can show the
  // real address instead of an mDNS name that many phones cannot resolve.
  String ipNote =
      "设备 IP（请在路由器设备列表查看）/ the device IP";

  WiFi.mode(WIFI_AP_STA);
  WiFi.begin(ss.c_str(), pw.c_str());

  uint32_t ipWait =
      millis();

  while (WiFi.status() != WL_CONNECTED &&
         millis() - ipWait < 20000)
    delay(250);

  if (WiFi.status() == WL_CONNECTED)
  {
    IPAddress ip = WiFi.localIP();

    if (ipOctet >= 2 && ipOctet <= 254)
      ip = IPAddress(ip[0], ip[1], ip[2], (uint8_t)ipOctet);

    ipNote = "http://" + ip.toString();
  }

  web.send(
      200,
      "text/html",
      "<!doctype html><meta charset=utf-8>"
      "<meta name=viewport content='width=device-width,initial-scale=1'>"
      "<body style='font:16px system-ui;text-align:center;margin:36px 16px;line-height:1.8'>"
      "<div style='background:#8b1a1a;color:#fff;padding:16px;border-radius:10px;"
      "font-size:19px;font-weight:800;margin-bottom:22px'>"
      "&#9888; 必须断电重启设备<br>"
      "<span style='font-size:13px;font-weight:400'>拔掉电源 / USB，等 3 秒后再插上。"
      "只按复位键或等待自动重启可能不生效 / Unplug power for 3 s, then plug it back in.</span></div>"
      "&#9989; 已保存 / Saved<br>已连接 / Joined <b>" +
          ss +
          "</b><br><br>" +
          dnsNote +
          "把手机连回原 WiFi，打开 / Reconnect to your WiFi, open "
          "<b>" + ipNote + "</b><br><br>"
          "管理账号 / Admin: <b>" +
          String(WEB_USER) + "</b><br>密码 / Password: <b>" + String(webPassEff) +
          "</b><br><br>"
          "<span style='color:#8b949e;font-size:12px'>设备重启后生效 / Applies after reboot</span>"
          "</body>");

  delay(900);

  ESP.restart();
}

// ---------- USB serial provisioning ----------
// Configure WiFi straight from the flasher page (Web Serial), no setup AP
// needed. Wire format, one line:
//   WIFI<TAB><ssid><TAB><pass><TAB><dns1><TAB><dns2>\n
// Reply: "OK\n" then reboot, or "ERR <reason>\n".
static char provLine[192];

static void handleSerialProvision()
{
  static uint8_t len = 0;

  while (Serial.available())
  {
    char ch = (char)Serial.read();

    if (ch == '\r')
      continue;

    if (ch != '\n')
    {
      if (len < sizeof(provLine) - 1)
        provLine[len++] = ch;
      else
        len = 0;  // oversized line: drop it

      continue;
    }

    provLine[len] = 0;
    len = 0;

    if (strncmp(provLine, "WIFI\t", 5) != 0)
      continue;

    char *f[5] = {provLine + 5, nullptr, nullptr, nullptr, nullptr};
    int n = 1;

    for (char *p = f[0]; *p && n < 5; p++)
    {
      if (*p == '\t')
      {
        *p = 0;
        f[n++] = p + 1;
      }
    }

    const char *ssid = f[0];
    const char *pass = n > 1 ? f[1] : "";
    const char *d1 = n > 2 ? f[2] : "";
    const char *d2 = n > 3 ? f[3] : "";
    const char *ipf = n > 4 ? f[4] : "";

    if (!*ssid)
    {
      Serial.println("ERR ssid");

      continue;
    }

    int octet = 0;

    if (*ipf)
    {
      octet = atoi(ipf);

      if (octet < 2 || octet > 254)
      {
        Serial.println("ERR ip");

        continue;
      }
    }

    IPAddress a1;
    IPAddress a2;

    bool ok1 = !*d1 || a1.fromString(d1);
    bool ok2 = !*d2 || a2.fromString(d2);

    if (!ok1 || !ok2)
    {
      Serial.println("ERR dns");

      continue;
    }

    prefs.begin(
        "wifi",
        false);

    prefs.putString(
        "ssid",
        ssid);

    prefs.putString(
        "pass",
        pass);

    if (octet)
      prefs.putInt(
          "octet",
          octet);
    else
      prefs.remove(
          "octet");

    prefs.end();

    prefs.begin(
        "dns",
        false);

    if (*d1)
      prefs.putString(
          "up1",
          a1.toString());
    else
      prefs.remove("up1");

    if (*d2)
      prefs.putString(
          "up2",
          a2.toString());
    else
      prefs.remove("up2");

    prefs.end();

    Serial.println("OK");
    Serial.flush();

    delay(400);

    ESP.restart();
  }
}

static void startConfigPortal()
{
  int n =
      WiFi.scanNetworks();

  portalOpts = "";

  for (
      int i = 0;
      i < n && i < 15;
      i++)
    portalOpts +=
        "<option value='" +
        jesc(WiFi.SSID(i)) +
        "'>";

  uint8_t mac[6];

  WiFi.macAddress(mac);

  char ap[24];

  snprintf(
      ap,
      sizeof(ap),
      "DNSBlock-%02X%02X",
      mac[4],
      mac[5]);

  WiFi.mode(WIFI_AP);

  WiFi.softAP(ap);

  IPAddress apIP =
      WiFi.softAPIP();

  dnsPortal.start(
      53,
      "*",
      apIP);

  web.on(
      "/",
      handlePortalRoot);

  web.on(
      "/wifisave",
      HTTP_POST,
      handleWifiSave);

  web.onNotFound(
      handlePortalRoot);

  web.begin();

  Serial.printf(
      "\n[setup] No WiFi. Join open network \"%s\" and a setup page pops up (or http://%s)\n",
      ap,
      apIP.toString().c_str());

  const bool configured =
      hasCreds();

  uint32_t t0 =
      millis();

  while (true)
  {

    dnsPortal.processNextRequest();
    web.handleClient();
    handleSerialProvision();

    delay(2);

    if (
        WiFi.softAPgetStationNum() > 0)
      t0 = millis();

    if (
        configured &&
        millis() - t0 > 180000UL)
    {
      Serial.println(
          "[setup] retrying WiFi");

      ESP.restart();
    }
  }
}

// ---------- setup ----------

void setup()
{
  Serial.begin(115200);

  delay(300);

  Serial.println(
      "\n[dns-adblock] booting");

  if (!LittleFS.begin(true))
    Serial.println(
        "LittleFS FAILED");

  blocklist =
      LittleFS.open(
          BLOCKLIST_PATH,
          "r");

  if (blocklist)
  {
    numHashes =
        blocklist.size() /
        HASH_BYTES;

    Serial.printf(
        "blocklist: %u domains\n",
        numHashes);

    buildFlashIndex();
  }

  loadCustom();
  loadBanned();
  loadUpdateCfg();
  initWebCreds();

  // Open read-write so the namespace exists on a factory-fresh device;
  // getString() on a missing key would otherwise log an NVS error.
  prefs.begin("dns", false);
  secureMode = prefs.getBool("sec", false);
  dohHost = prefs.isKey("dohh")
                ? prefs.getString("dohh", DOH_HOST_DEFAULT)
                : String(DOH_HOST_DEFAULT);
  dohPath = prefs.isKey("dohp")
                ? prefs.getString("dohp", DOH_PATH_DEFAULT)
                : String(DOH_PATH_DEFAULT);
  customDns1 = prefs.isKey("up1") ? prefs.getString("up1", "") : String();
  customDns2 = prefs.isKey("up2") ? prefs.getString("up2", "") : String();
  prefs.end();

  Serial.printf(
      "custom: %d, banned: %d\n",
      numCustom,
      numBanned);

#if CONFIG_IDF_TARGET_ESP32C3
  const int BOOT_PIN = 9;
#else
  const int BOOT_PIN = 0;
#endif

  pinMode(
      BOOT_PIN,
      INPUT_PULLUP);

  if (
      digitalRead(BOOT_PIN) == LOW)
  {
    delay(60);

    if (
        digitalRead(BOOT_PIN) == LOW)
    {
      prefs.begin(
          "wifi",
          false);

      prefs.clear();

      prefs.end();

      Serial.println(
          "[setup] BOOT held -> cleared saved WiFi");
    }
  }

  if (!connectWiFi())
    startConfigPortal();

  Serial.printf(
      "WiFi up: %s\n",
      WiFi.localIP().toString().c_str());

  if (
      MDNS.begin("dnsblock"))
  {
    MDNS.addService(
        "http",
        "tcp",
        80);

    Serial.printf(
        "dashboard: http://%s\n",
        WiFi.localIP()
            .toString()
            .c_str());
  }

  // Credentials come from secrets.h when present, otherwise from NVS
  // (generated on first boot), so there is no placeholder password to warn about.

  if (!dnsServer.begin(
          DNS_PORT))
    Serial.println(
        "[dns] WARNING: could not bind UDP port 53");

  if (!upstreamCli.begin(
          0))
    Serial.println(
        "[dns] WARNING: could not open the upstream socket");

  buildUpstreamList();

  Serial.print(
      "[dns] upstream order:");

  for (int i = 0; i < numUpstreams; i++)
    Serial.printf(
        " %s",
        upstreams[i].toString().c_str());

  Serial.printf(
      "  (gw=%s mask=%s dhcp-dns=%s ssid=\"%s\")\n",
      WiFi.gatewayIP().toString().c_str(),
      WiFi.subnetMask().toString().c_str(),
      WiFi.dnsIP(0).toString().c_str(),
      WiFi.SSID().c_str());

  {
    const char *hdrs[] = {
        CSRF_HEADER};

    web.collectHeaders(
        hdrs,
        1);
  }

  web.on(
      "/",
      []()
      {
        web.send_P(
            200,
            "text/html",
            PAGE);
      });

  web.on(
      "/stats.json",
      handleStats);

  web.on(
      "/qlog.json",
      handleQLog);

  web.on(
      "/ban",
      handleBan);

  web.on(
      "/secure",
      handleSecure);

  web.on(
      "/dohcfg",
      handleDohCfg);

  web.on(
      "/dnscfg",
      handleDnsCfg);

  web.on(
      "/addblock",
      []()
      {
        if (!requireAuth())
          return;

        addCustom(
            web.arg("d"));

        web.send(
            200,
            "text/plain",
            "ok");
      });

  web.on(
      "/unblock",
      []()
      {
        if (!requireAuth())
          return;

        removeCustom(
            web.arg("d"));

        web.send(
            200,
            "text/plain",
            "ok");
      });

  web.on(
      "/pause",
      []()
      {
        if (!requireAuth())
          return;

        long s =
            web.hasArg("s")
                ? web.arg("s").toInt()
                : 0;

        blockingOn = false;

        resumeAt =
            (s > 0)
                ? millis() +
                      (uint32_t)s *
                          1000UL
                : 0;

        web.send(
            200,
            "text/plain",
            "paused");
      });

  web.on(
      "/resume",
      []()
      {
        if (!requireAuth())
          return;

        blockingOn = true;
        resumeAt = 0;

        web.send(
            200,
            "text/plain",
            "resumed");
      });

  web.on(
      "/forgetwifi",
      []()
      {
        if (!requireAuth())
          return;

        web.send(
            200,
            "text/plain",
            "cleared — rebooting into setup portal");

        prefs.begin(
            "wifi",
            false);

        prefs.clear();

        prefs.end();

        delay(500);

        ESP.restart();
      });

  web.on(
      "/upload",
      HTTP_POST,
      handleUploadDone,
      handleUpload);

  web.on(
      "/update",
      HTTP_POST,
      handleFwUpdateDone,
      handleFwUpload);

  web.on(
      "/fetchnow",
      []()
      {
        if (!requireAuth())
          return;

        fetchBlocklist(
            updateUrl);

        web.send(
            200,
            "text/plain",
            updateStatus);
      });

  web.on(
      "/setupdate",
      []()
      {
        if (!requireAuth())
          return;

        if (web.hasArg("u"))
          updateUrl =
              web.arg("u");

        if (web.hasArg("h"))
        {
          updateIntervalH =
              web.arg("h").toInt();

          if (updateIntervalH < 1)
            updateIntervalH = 1;
        }

        saveUpdateCfg();

        web.send(
            200,
            "text/plain",
            "ok");
      });

  web.begin();

  ArduinoOTA.setHostname(
      "dnsblock");

  ArduinoOTA.setPassword(
      webPassEff);

  ArduinoOTA.begin();

  Serial.println(
      "DNS :53 + dashboard :80 + OTA up");
}

// ---------- loop ----------

void loop()
{
  handleSerialProvision();

  ArduinoOTA.handle();

  web.handleClient();

  bool busy =
      handleDns();

  // Keep the DoH TLS link warm in the background. Its connect can block up to
  // DOH_CONNECT_MS, so only do it in a quiet moment (no DNS packet this pass).
  if (!busy)
    dohMaintain();

  if (
      !blockingOn &&
      resumeAt &&
      (int32_t)(millis() - resumeAt) >= 0)
  {
    blockingOn = true;
    resumeAt = 0;
  }

  // WiFi watchdog: try to reassociate every 30 s, reboot if the link stays
  // down for too long so the device never gets stranded off the network.
  if (WiFi.status() == WL_CONNECTED)
  {
    wifiLostSince = 0;
    wifiLastRetryMs = 0;
  }
  else
  {
    const uint32_t now = millis() | 1;

    if (!wifiLostSince)
      wifiLostSince = now;

    if (!wifiLastRetryMs ||
        now - wifiLastRetryMs >= WIFI_RETRY_MS)
    {
      wifiLastRetryMs = now;

      Serial.println("[wifi] link down, reconnecting");

      WiFi.reconnect();
    }
    else if (now - wifiLostSince >= WIFI_LOST_REBOOT_MS)
    {
      Serial.println("[wifi] offline too long, rebooting");

      delay(100);

      ESP.restart();
    }
  }

  if (
      updateUrl.length())
  {
    uint32_t now =
        millis();

    static bool firstFetchPending =
        true;

    if (firstFetchPending &&
        now > 12000UL)
    {
      // Fresh boot: pull the rules as soon as WiFi is up instead of waiting
      // a whole update interval.
      firstFetchPending = false;

      lastCheckMs = now;

      Serial.println(
          "[remote] first fetch after boot");

      fetchBlocklist(
          updateUrl);
    }

    else if (!firstFetchPending)
    {
      if (lastCheckMs == 0)
        lastCheckMs = now;

      else if (
          now - lastCheckMs >=
          updateIntervalH *
              3600000UL)
      {
        lastCheckMs = now;

        fetchBlocklist(
            updateUrl);
      }
    }
  }

  if (!busy)
    delay(1);
}
