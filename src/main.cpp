#include <Arduino.h>
#include <WiFi.h>
#include <AsyncUDP.h>
#include <ESPAsyncWebServer.h>
#include <Preferences.h>
#include <vector>
#include <algorithm>
#include "secrets.h"

namespace {
constexpr uint16_t DNS_PORT = 53;
constexpr size_t MAX_DNS_PACKET = 512;
constexpr size_t MAX_DOMAINS = 100;
constexpr size_t MAX_PENDING = 24;
constexpr uint32_t QUERY_TIMEOUT_MS = 2500;

AsyncUDP dnsSocket;
AsyncUDP upstreamSocket;
AsyncWebServer server(80);
Preferences preferences;

struct Pending {
  bool used = false;
  uint16_t upstreamId = 0;
  uint16_t clientId = 0;
  IPAddress clientIp;
  uint16_t clientPort = 0;
  uint32_t createdAt = 0;
};
Pending pending[MAX_PENDING];
std::vector<String> blocklist;
bool filteringEnabled = true;
uint32_t queryCount = 0;
uint32_t blockedCount = 0;
uint16_t nextId = 0x4000;

void put16(uint8_t* p, uint16_t v) {
  p[0] = static_cast<uint8_t>(v >> 8);
  p[1] = static_cast<uint8_t>(v);
}
uint16_t get16(const uint8_t* p) {
  return (static_cast<uint16_t>(p[0]) << 8) | p[1];
}

String cleanDomain(String s) {
  s.trim();
  s.toLowerCase();
  while (s.startsWith(".")) s.remove(0, 1);
  while (s.endsWith(".")) s.remove(s.length() - 1);
  return s;
}

bool validDomain(const String& s) {
  if (!s.length() || s.length() > 253) return false;
  for (size_t i = 0; i < s.length(); ++i) {
    char c = s[i];
    if (!(isalnum(static_cast<unsigned char>(c)) || c == '-' || c == '.')) return false;
    if (c == '.' && (i == 0 || i == s.length() - 1 || s[i - 1] == '.')) return false;
  }
  return true;
}

bool blockedHost(const String& host) {
  for (const String& domain : blocklist) {
    if (host == domain || (host.length() > domain.length() && host.endsWith("." + domain))) return true;
  }
  return false;
}

// Decode a standard uncompressed QNAME from the question section.
bool parseQuestion(const uint8_t* p, size_t n, String& host, size_t& end, uint16_t& type) {
  if (n < 17 || get16(p + 4) != 1) return false;
  size_t pos = 12;
  host = "";
  while (pos < n) {
    uint8_t label = p[pos++];
    if (!label) break;
    if ((label & 0xC0) || label > 63 || pos + label > n) return false;
    if (host.length()) host += '.';
    for (uint8_t i = 0; i < label; ++i) {
      char c = static_cast<char>(p[pos++]);
      host += static_cast<char>(tolower(static_cast<unsigned char>(c)));
    }
    if (host.length() > 253) return false;
  }
  if (pos + 4 > n) return false;
  type = get16(p + pos);
  if (get16(p + pos + 2) != 1) return false;
  end = pos + 4;
  return validDomain(host);
}

void answerBlocked(const AsyncUDPPacket& req, uint16_t type) {
  uint8_t out[MAX_DNS_PACKET];
  size_t n = req.length();
  if (n + 28 > sizeof(out)) return;
  memcpy(out, req.data(), n);
  uint16_t flags = get16(out + 2);
  put16(out + 2, static_cast<uint16_t>((flags | 0x8080) & 0xFFF0));
  put16(out + 4, 1);
  put16(out + 6, 0);
  put16(out + 8, 0);
  put16(out + 10, 0);
  size_t pos = n;
  if (type == 1 || type == 28) {
    out[pos++] = 0xC0; out[pos++] = 0x0C;
    put16(out + pos, type); pos += 2;
    put16(out + pos, 1); pos += 2;
    put16(out + pos, 30); pos += 4;
    if (type == 1) {
      put16(out + pos, 4); pos += 2;
      memset(out + pos, 0, 4); pos += 4;
    } else {
      put16(out + pos, 16); pos += 2;
      memset(out + pos, 0, 16); pos += 16;
    }
    put16(out + 6, 1);
  }
  dnsSocket.writeTo(out, pos, req.remoteIP(), req.remotePort());
}

int freeSlot() {
  for (int i = 0; i < static_cast<int>(MAX_PENDING); ++i) if (!pending[i].used) return i;
  return -1;
}
int slotForId(uint16_t id) {
  for (int i = 0; i < static_cast<int>(MAX_PENDING); ++i)
    if (pending[i].used && pending[i].upstreamId == id) return i;
  return -1;
}

void onDnsQuery(AsyncUDPPacket packet) {
  size_t n = packet.length();
  if (n < 17 || n > MAX_DNS_PACKET) return;
  const uint8_t* p = packet.data();
  uint16_t flags = get16(p + 2);
  if ((flags & 0x8000) || (flags & 0x7800)) return; // response or non-standard opcode

  String host;
  size_t questionEnd;
  uint16_t type;
  if (!parseQuestion(p, n, host, questionEnd, type)) return;
  ++queryCount;

  if (filteringEnabled && blockedHost(host)) {
    ++blockedCount;
    Serial.printf("[BLOCK] %s type=%u\n", host.c_str(), type);
    answerBlocked(packet, type);
    return;
  }

  int slot = freeSlot();
  if (slot < 0) return;
  uint8_t out[MAX_DNS_PACKET];
  memcpy(out, p, n);
  uint16_t id = ++nextId;
  while (slotForId(id) >= 0) ++id;
  put16(out, id);

  pending[slot].used = true;
  pending[slot].upstreamId = id;
  pending[slot].clientId = get16(p);
  pending[slot].clientIp = packet.remoteIP();
  pending[slot].clientPort = packet.remotePort();
  pending[slot].createdAt = millis();

  if (!upstreamSocket.writeTo(out, n, DNS_UPSTREAM, DNS_PORT)) {
    pending[slot].used = false;
  }
}

void onDnsResponse(AsyncUDPPacket packet) {
  if (packet.remoteIP() != DNS_UPSTREAM || packet.length() < 12 || packet.length() > MAX_DNS_PACKET) return;
  int slot = slotForId(get16(packet.data()));
  if (slot < 0) return;
  uint8_t out[MAX_DNS_PACKET];
  size_t n = packet.length();
  memcpy(out, packet.data(), n);
  put16(out, pending[slot].clientId);
  dnsSocket.writeTo(out, n, pending[slot].clientIp, pending[slot].clientPort);
  pending[slot].used = false;
}

void expireQueries() {
  uint32_t now = millis();
  for (auto& item : pending)
    if (item.used && now - item.createdAt > QUERY_TIMEOUT_MS) item.used = false;
}

void persistBlocklist() {
  String json = "[";
  for (size_t i = 0; i < blocklist.size(); ++i) {
    if (i) json += ",";
    json += "\"" + blocklist[i] + "\"";
  }
  json += "]";
  preferences.putString("domains", json);
}

void loadBlocklist() {
  blocklist.clear();
  String saved = preferences.getString("domains", "[]");
  // The stored format is a simple JSON string array; parse conservatively.
  int pos = 0;
  while ((pos = saved.indexOf('"', pos)) >= 0) {
    int end = saved.indexOf('"', pos + 1);
    if (end < 0) break;
    String d = cleanDomain(saved.substring(pos + 1, end));
    if (validDomain(d) && blocklist.size() < MAX_DOMAINS) blocklist.push_back(d);
    pos = end + 1;
  }
}

bool auth(AsyncWebServerRequest* request) {
  if (!request->authenticate("admin", ADMIN_PASSWORD)) {
    request->requestAuthentication();
    return false;
  }
  return true;
}

String statusPayload() {
  String s = "{\"connected\":";
  s += WiFi.isConnected() ? "true" : "false";
  s += ",\"ip\":\"" + WiFi.localIP().toString() + "\",\"enabled\":";
  s += filteringEnabled ? "true" : "false";
  s += ",\"queries\":" + String(queryCount);
  s += ",\"blocked\":" + String(blockedCount);
  s += ",\"domains\":" + String(blocklist.size()) + "}";
  return s;
}

void configureDashboard() {
  server.on("/", HTTP_GET, [](AsyncWebServerRequest* r) {
    if (!auth(r)) return;
    r->send(200, "text/html", R"HTML(
<!doctype html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Network Guardian</title>
<style>body{font:16px system-ui;background:#0c1424;color:#edf2ff;margin:0;padding:24px}main{max-width:760px;margin:auto}.card{background:#17243a;border:1px solid #30425e;border-radius:14px;padding:18px;margin:14px 0}.muted{color:#a9b7ce}.stats{display:flex;gap:28px;flex-wrap:wrap}.stats b{display:block;font-size:26px}button{background:#3478f6;color:white;border:0;border-radius:8px;padding:10px 14px;cursor:pointer}input{background:#0c1424;color:white;border:1px solid #526580;border-radius:8px;padding:10px}li{padding:7px 0}li button{background:#a43e4b;margin-left:12px}</style></head>
<body><main><h1>Network Guardian</h1><p class="muted">ESP32-S3 DNS filtering controller</p>
<section class="card"><div class="stats"><div>Queries<b id="q">—</b></div><div>Blocked<b id="b">—</b></div><div>Domains<b id="n">—</b></div></div><p id="state">Loading…</p><button onclick="toggleFilter()">Toggle filtering</button></section>
<section class="card"><h2>Blocklist</h2><form id="add"><input id="domain" placeholder="example.com" required><button>Add</button></form><ul id="items"></ul><p class="muted">A domain entry also matches its subdomains.</p></section>
</main><script>
async function call(path,method='GET'){let r=await fetch(path,{method});if(!r.ok)throw Error(r.status);return r.json()}
async function refresh(){try{let s=await call('/api/status'),d=await call('/api/domains');q.textContent=s.queries;b.textContent=s.blocked;n.textContent=s.domains;state.textContent=(s.enabled?'Filtering enabled':'Filtering disabled')+' · '+s.ip;items.innerHTML='';d.forEach(x=>{let li=document.createElement('li'),t=document.createTextNode(x),b=document.createElement('button');b.textContent='Remove';b.onclick=()=>removeDomain(x);li.append(t,b);items.append(li)})}catch(e){state.textContent='API error: '+e}}
async function toggleFilter(){await call('/api/toggle','POST');refresh()}
async function removeDomain(x){await call('/api/remove?domain='+encodeURIComponent(x),'POST');refresh()}
add.onsubmit=async e=>{e.preventDefault();await call('/api/add?domain='+encodeURIComponent(domain.value),'POST');domain.value='';refresh()}
refresh();setInterval(refresh,5000);
</script></body></html>)HTML");
  });
  server.on("/api/status", HTTP_GET, [](AsyncWebServerRequest* r) {
    if (auth(r)) r->send(200, "application/json", statusPayload());
  });
  server.on("/api/domains", HTTP_GET, [](AsyncWebServerRequest* r) {
    if (!auth(r)) return;
    String out = "[";
    for (size_t i = 0; i < blocklist.size(); ++i) {
      if (i) out += ",";
      out += "\"" + blocklist[i] + "\"";
    }
    out += "]";
    r->send(200, "application/json", out);
  });
  server.on("/api/add", HTTP_POST, [](AsyncWebServerRequest* r) {
    if (!auth(r)) return;
    if (!r->hasParam("domain")) { r->send(400, "application/json", "{\"error\":\"domain required\"}"); return; }
    String d = cleanDomain(r->getParam("domain")->value());
    if (!validDomain(d)) { r->send(400, "application/json", "{\"error\":\"invalid domain\"}"); return; }
    if (std::find(blocklist.begin(), blocklist.end(), d) == blocklist.end()) {
      if (blocklist.size() >= MAX_DOMAINS) { r->send(507, "application/json", "{\"error\":\"blocklist full\"}"); return; }
      blocklist.push_back(d);
      persistBlocklist();
    }
    r->send(200, "application/json", "{\"ok\":true}");
  });
  server.on("/api/remove", HTTP_POST, [](AsyncWebServerRequest* r) {
    if (!auth(r)) return;
    if (!r->hasParam("domain")) { r->send(400, "application/json", "{\"error\":\"domain required\"}"); return; }
    String d = cleanDomain(r->getParam("domain")->value());
    auto it = std::find(blocklist.begin(), blocklist.end(), d);
    if (it != blocklist.end()) { blocklist.erase(it); persistBlocklist(); }
    r->send(200, "application/json", "{\"ok\":true}");
  });
  server.on("/api/toggle", HTTP_POST, [](AsyncWebServerRequest* r) {
    if (!auth(r)) return;
    filteringEnabled = !filteringEnabled;
    preferences.putBool("enabled", filteringEnabled);
    r->send(200, "application/json", filteringEnabled ? "{\"enabled\":true}" : "{\"enabled\":false}");
  });
  server.begin();
}

void connectNetwork() {
  WiFi.mode(WIFI_STA);
  WiFi.setSleep(false);
  WiFi.config(DEVICE_IP, GATEWAY_IP, SUBNET_MASK, DNS_UPSTREAM);
  WiFi.begin(WIFI_SSID, WIFI_PASSWORD);
  Serial.printf("[WiFi] Connecting to %s", WIFI_SSID);
  uint32_t started = millis();
  while (WiFi.status() != WL_CONNECTED && millis() - started < 30000) {
    delay(400);
    Serial.print(".");
  }
  Serial.println();
  if (WiFi.status() != WL_CONNECTED) {
    Serial.println("[WiFi] Failed; restarting in 10 seconds");
    delay(10000);
    ESP.restart();
  }
  Serial.printf("[WiFi] IP: %s\n", WiFi.localIP().toString().c_str());
}
} // namespace

void setup() {
  Serial.begin(115200);
  delay(500);
  Serial.println("\n=== Network Guardian / ESP32-S3 ===");
  preferences.begin("guardian", false);
  filteringEnabled = preferences.getBool("enabled", true);
  const bool hasSavedBlocklist = preferences.isKey("domains");
  loadBlocklist();

  // Seed defaults only on first boot. A user's intentional removals survive reboot.
  const char* defaults[] = {
    "instagram.com", "cdninstagram.com", "snapchat.com", "sc-cdn.net",
    "youtube.com", "youtu.be", "googlevideo.com", "ytimg.com",
    "twitch.tv", "ttvnw.net", "jtvnw.net", "tiktok.com", "tiktokv.com",
    "facebook.com", "reddit.com", "discord.com", "x.com", "twitter.com"
  };
  if (!hasSavedBlocklist) {
    for (const char* item : defaults) {
      String d(item);
      if (std::find(blocklist.begin(), blocklist.end(), d) == blocklist.end() &&
          blocklist.size() < MAX_DOMAINS) blocklist.push_back(d);
    }
    persistBlocklist();
  }

  connectNetwork();
  if (dnsSocket.listen(DNS_PORT)) {
    dnsSocket.onPacket([](AsyncUDPPacket packet) { onDnsQuery(packet); });
    Serial.println("[DNS] Listening on UDP/53");
  } else Serial.println("[DNS] ERROR: could not bind UDP/53");

  if (upstreamSocket.listen(53000)) {
    upstreamSocket.onPacket([](AsyncUDPPacket packet) { onDnsResponse(packet); });
    Serial.println("[DNS] Upstream socket ready");
  } else Serial.println("[DNS] ERROR: upstream socket unavailable");

  configureDashboard();
  Serial.printf("[WEB] Dashboard: http://%s/\n", WiFi.localIP().toString().c_str());
}

void loop() {
  static uint32_t lastCheck = 0;
  if (millis() - lastCheck > 5000) {
    lastCheck = millis();
    expireQueries();
    if (WiFi.status() != WL_CONNECTED) {
      Serial.println("[WiFi] Lost connection; reconnecting");
      WiFi.reconnect();
    }
  }
  delay(10);
}
