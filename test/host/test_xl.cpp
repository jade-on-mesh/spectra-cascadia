// Host-side tests for the XL build: app login, requests and remote CLI,
// checked against upstream MeshCore's own ed25519 (orlp) key exchange.
// Build/run with ./run.sh (needs rweather Crypto sources).
#include <stdint.h>
#include <assert.h>
#include <string>

static uint32_t fake_config[256];
static uint32_t fake_journal[256];
static uint32_t fake_acl[256];
static uint32_t fake_uid[3] = { 0x11223344, 0x55667788, 0x99AABBCC };
#define CONFIG_ADDR  ((uintptr_t)fake_config)
#define JOURNAL_ADDR ((uintptr_t)fake_journal)
#define ACL_ADDR     ((uintptr_t)fake_acl)
#define UID_BASE     ((uintptr_t)fake_uid)
#define SPECTER_XL 1
extern "C" {
#include "ed_25519.h"
}

#include "Arduino.h"
uint32_t fake_ms = 0;
FakeSerial Serial1;

static uint32_t* page_for(uint32_t addr, uint32_t* idx) {
    uint32_t c = (uint32_t)(uintptr_t)fake_config, j = (uint32_t)(uintptr_t)fake_journal;
    if (addr - c < 1024) { *idx = (addr - c) / 4; return fake_config; }
    if (addr - j < 1024) { *idx = (addr - j) / 4; return fake_journal; }
    uint32_t q = (uint32_t)(uintptr_t)fake_acl;
    if (addr - q < 1024) { *idx = (addr - q) / 4; return fake_acl; }
    assert(!"flash address outside the two pages");
    return nullptr;
}
int HAL_FLASHEx_Erase(FLASH_EraseInitTypeDef* e, uint32_t*) {
    uint32_t i; uint32_t* p = page_for(e->PageAddress, &i);
    memset(p, 0xFF, 1024); return 0;
}
int HAL_FLASH_Program(uint32_t, uint32_t addr, uint64_t v) {
    uint32_t i; uint32_t* p = page_for(addr, &i);
    assert(p[i] == 0xFFFFFFFF);          // flash programs once per erase
    p[i] = (uint32_t)v; return 0;
}

#include "SPI.h"
#include "IWatchdog.h"
FakeSPI SPI; FakeWD IWatchdog;
#include "../../src/main.cpp"

// ── host versions of the STM32-only power helpers
static uint16_t fake_adc[18];
static uint16_t fake_bkp = 0;
struct StandbyEntered {};
uint16_t adc_read(uint8_t ch) { return fake_adc[ch]; }
uint16_t bkp_read(void) { return fake_bkp; }
void bkp_write(uint16_t v) { fake_bkp = v; }
void enter_standby(void) { throw StandbyEntered(); }
struct BootloaderEntered {};
void rom_bootloader(void) { throw BootloaderEntered(); }
static bool fake_dio1_wired = true, fake_dio1_level = false;
bool dio1_high(void) { return fake_dio1_level; }
bool dio1_selftest_hw(void) { return fake_dio1_wired; }
static uint16_t fake_bkp_dr[8];
static uint32_t fake_csr = (1UL << 27) | (1UL << 26);     // power-on
uint16_t bkp_get(int n) { return fake_bkp_dr[n]; }
void bkp_set(int n, uint16_t v) { fake_bkp_dr[n] = v; }
uint32_t reset_csr(void) { uint32_t c = fake_csr; fake_csr = 0; return c; }
static void set_vdd(uint32_t mv) { fake_adc[17] = (uint16_t)(1200UL * 4095UL / mv); }
static void set_pin_mv(uint8_t ch, uint32_t pin_mv, uint32_t vdd) { fake_adc[ch] = (uint16_t)(pin_mv * 4095UL / vdd); }

static int fails = 0;
#define CHECK(c, msg) do { if (c) printf("PASS  %s\n", msg); else { printf("FAIL  %s\n", msg); fails++; } } while (0)

static int queued() { int n = 0; for (int i = 0; i < TXQ_SIZE; i++) n += txq[i].used; return n; }
static TxItem* last_q() { TxItem* b = nullptr; for (int i = 0; i < TXQ_SIZE; i++) if (txq[i].used) b = &txq[i]; return b; }
static void clearq() { for (int i = 0; i < TXQ_SIZE; i++) txq[i].used = false; }

static std::string cli(const char* line) {
    Serial1.out.clear();
    Serial1.in = std::string(line) + "\r";
    cli_poll();
    size_t p = Serial1.out.find("  -> ");
    if (p == std::string::npos) return "";
    std::string r = Serial1.out.substr(p + 5);
    if (!r.empty() && r.back() == '\n') r.pop_back();
    return r;
}

// ── a minimal MeshCore *client* (the app/companion side), written from
//    upstream's Utils::encryptThenMAC / MACThenDecrypt
static int c_enc(const uint8_t* ss, uint8_t* dest, const uint8_t* src, int len) {
    AES128 aes; aes.setKey(ss, 16);
    int n = 0;
    for (; len > 0; len -= 16, src += 16, n += 16) {
        uint8_t b[16] = {0}; memcpy(b, src, len < 16 ? len : 16); aes.encryptBlock(dest + 2 + n, b);
    }
    SHA256 h; h.resetHMAC(ss, 32); h.update(dest + 2, n); h.finalizeHMAC(ss, 32, dest, 2);
    return n + 2;
}
static int c_dec(const uint8_t* ss, uint8_t* dest, const uint8_t* src, int len) {
    uint8_t mac[2]; SHA256 h; h.resetHMAC(ss, 32); h.update(src + 2, len - 2); h.finalizeHMAC(ss, 32, mac, 2);
    if (memcmp(mac, src, 2)) return -1;
    AES128 aes; aes.setKey(ss, 16);
    int n = 0; for (; n + 16 <= len - 2; n += 16) aes.decryptBlock(dest + n, src + 2 + n);
    return n;
}

struct Client { uint8_t seed[32], pub[32], prv[64], ss[32]; };
static void mk_client(Client& c, uint8_t k) {
    for (int i = 0; i < 32; i++) c.seed[i] = (uint8_t)(k * 31 + i * 5 + 1);
    ed25519_create_keypair(c.pub, c.prv, c.seed);
    ed25519_key_exchange(c.ss, own_pubkey, c.prv);           // the app's side of the shared secret
}

// Build a packet: hdr, path (hash_count 1-byte hashes), payload
static int mk_pkt(uint8_t* out, uint8_t hdr, const uint8_t* path, int hops, const uint8_t* pl, int plen) {
    int n = 0; out[n++] = hdr; out[n++] = (uint8_t)hops;
    memcpy(out + n, path, hops); n += hops; memcpy(out + n, pl, plen); return n + plen;
}
// Datagram payload (REQ / TXT_MSG / PATH) from client to repeater
static int mk_dgram(uint8_t* pl, const Client& c, const uint8_t* data, int len) {
    pl[0] = own_pubkey[0]; pl[1] = c.pub[0]; return 2 + c_enc(c.ss, pl + 2, data, len);
}
// Decrypt a queued reply addressed to client c; returns plaintext length or -1
static int open_reply(const TxItem* t, const Client& c, Pkt& p, uint8_t* out) {
    if (!t || !parse(t->buf, t->len, p)) return -1;
    if (p.payload[0] != c.pub[0] || p.payload[1] != own_pubkey[0]) return -1;
    return c_dec(c.ss, out, p.payload + 2, p.payload_len - 2);
}

static uint32_t ts_now = 1800000000UL;

int main() {
    set_vdd(3300); fake_adc[16] = (uint16_t)(1430UL * 4095UL / 3300UL);
    memset(fake_config, 0xFF, sizeof(fake_config));
    memset(fake_journal, 0xFF, sizeof(fake_journal));
    memset(fake_acl, 0xFF, sizeof(fake_acl));
    setup();
    printf("own hash %02x\n", own_pubkey[0]);
    CHECK(Serial1.out.find("App login: off") != std::string::npos, "fresh XL boot: app login off until a password is set");

    // ── 1.19.0.1.1: cold-start repeat hold (Halo Keymind Cascade 1.19.0.1, REPEAT_STARTUP_MS)
    { uint8_t pk[] = { (PT_GRP_TXT << 2) | ROUTE_FLOOD, 1, 0x45, 0x34, 9, 8, 7, 6, 5, 4, 3, 2, 1, 0 };
      clearq(); on_receive(pk, sizeof(pk), 0);
      CHECK(cold_hold && queued() == 0 && !strcmp(reset_why, "power-on / brownout"), "power-on reset: nothing forwarded in the first 45 s");
      CHECK(fake_ms < REPEAT_STARTUP_MS, "(still inside the window)");
      fake_ms = REPEAT_STARTUP_MS - 1; bf_update(battery_mv());
      CHECK(cold_hold, "the hold lasts until 45 s");
      fake_ms = REPEAT_STARTUP_MS; bf_update(battery_mv());
      CHECK(!cold_hold, "the hold ends at 45 s even on a quiet mesh (30 s battery check)");
      pk[5] ^= 0x55; clearq(); on_receive(pk, sizeof(pk), 0);
      CHECK(queued() == 1, "forwarding starts 45 s after power-on");
      clearq(); for (int i = 0; i < RT_SLOTS; i++) rt[i].used = false; }

    // ── key agreement must match upstream's orlp ed25519_key_exchange, both ways
    { uint8_t opub[32], oprv[64]; ed25519_create_keypair(opub, oprv, cfg.privkey);
      CHECK(!memcmp(opub, own_pubkey, 32), "orlp and rweather derive the same public key from our seed");
      int ok = 0;
      for (int k = 0; k < 20; k++) {
          Client c; mk_client(c, (uint8_t)k);
          uint8_t mine[32], theirs[32]; ecdh(mine, c.pub);
          ed25519_key_exchange(theirs, c.pub, oprv);
          ok += !memcmp(mine, c.ss, 32) && !memcmp(theirs, c.ss, 32);
      }
      CHECK(ok == 20, "ECDH secret matches the app side for 20 random clients"); }

    Client a; mk_client(a, 1);
    uint8_t hop = 0x77;
    bool limiter_on = false;                                       // the login limiter has its own test
    auto login = [&](const Client& c, const char* pw, uint32_t ts, bool flood) {
        if (!limiter_on) { xl_lg_n = 0; xl_lock_until = 0; xl_bad = 0; }
        uint8_t data[32]; memcpy(data, &ts, 4); strcpy((char*)data + 4, pw);
        uint8_t pl[120]; pl[0] = own_pubkey[0]; memcpy(pl + 1, c.pub, 32);
        int pn = 33 + c_enc(c.ss, pl + 33, data, 4 + strlen(pw));
        uint8_t pk[200]; int n = mk_pkt(pk, (PT_ANON_REQ << 2) | (flood ? ROUTE_FLOOD : ROUTE_DIRECT), &hop, flood ? 1 : 0, pl, pn);
        clearq(); on_receive(pk, n, 20);
    };

    login(a, "", ts_now++, true);
    CHECK(queued() == 0, "no password configured: login refused (even blank)");
    login(a, "password", ts_now++, true);
    CHECK(queued() == 0, "no password configured: upstream's default 'password' refused");

    CHECK(cli("password hunter2") == "password now: hunter2", "password <x> over USB");
    CHECK(cli("get guest") == "> off", "fresh install: guest logins off (1.18.0.1)");
    CHECK(cli("set guest.password visitor") == "OK - guest logins are off (set guest on)" && cli("get guest.password") == "> visitor",
          "guest.password set/get, with a hint while guests are off");
    CHECK(cli("set guest maybe") == "Err - use get guest or set guest on|off", "set guest: on or off only");
    CHECK(cli("set guest on") == "OK - guest on" && cli("get guest") == "> on", "set guest on");
    CHECK(cli("password 0123456789abcdefg").find("max 15") != std::string::npos, "password length limit");

    // persists across reboot
    setup();
    CHECK(Serial1.out.find("App login: on") != std::string::npos && !strcmp(auth.admin_pw, "hunter2")
          && !strcmp(auth.guest_pw, "visitor"), "passwords survive reboot");

    // ── wrong password / wrong key
    login(a, "nope", ts_now++, true);
    CHECK(queued() == 0, "wrong password: no reply, not forwarded");
    { Client imp = a; for (int i = 0; i < 32; i++) imp.ss[i] ^= 0x5A;     // can't derive the secret
      login(imp, "hunter2", ts_now++, true);
      TxItem* t = last_q();
      CHECK(queued() == 1 && t->buf[1] == 2, "undecryptable ANON_REQ is just forwarded like any flood"); }

    // ── admin login by flood → PATH return carrying the login response
    { login(a, "hunter2", ts_now++, true);
      Pkt p; uint8_t d[200]; int n = open_reply(last_q(), a, p, d);
      CHECK(queued() == 1 && p.ptype == PT_PATH && (p.route == ROUTE_FLOOD || p.route == ROUTE_TRANSPORT_FLOOD) && p.hash_count == 0,
            "flood login answered with a flooded PATH packet");
      CHECK(n >= 16 && d[0] == 1 && d[1] == hop && d[2] == PT_RESPONSE, "PATH carries our route back (1 hop via 0x77) + RESPONSE");
      const uint8_t* r = d + 3;
      uint32_t now; memcpy(&now, r, 4);
      CHECK(r[4] == 0 && r[6] == 1 && r[7] == 3 && r[12] == 2 && now >= 1600000000UL - 1 + 1 - 1,
            "login OK: admin flag, perms=3, firmware level 2");
      clearq(); }

    // replayed login (same timestamp, new path) is rejected
    { uint32_t ts = ts_now - 1; uint8_t data[32]; memcpy(data, &ts, 4); strcpy((char*)data + 4, "hunter2");
      uint8_t pl[120]; pl[0] = own_pubkey[0]; memcpy(pl + 1, a.pub, 32);
      int pn = 33 + c_enc(a.ss, pl + 33, data, 11);
      uint8_t path2[2] = { 0x31, 0x32 };
      uint8_t pk[200]; int n = mk_pkt(pk, (PT_ANON_REQ << 2) | ROUTE_FLOOD, path2, 2, pl, pn);
      clearq(); on_receive(pk, n, 20);
      CHECK(queued() == 0, "replayed login rejected"); }

    // ── client tells us its route (PATH) → replies go direct
    { uint8_t data[8] = { 1, hop, 0xFF, 0, 0, 0, 0, 0 };
      uint8_t pl[64]; int pn = mk_dgram(pl, a, data, 3);
      uint8_t pk[100]; int n = mk_pkt(pk, (PT_PATH << 2) | ROUTE_DIRECT, NULL, 0, pl, pn);
      clearq(); on_receive(pk, n, 20);
      XlClient* c = xl_find(a.pub);
      CHECK(queued() == 0 && c && c->out_len == 1 && c->out_path[0] == hop, "PATH from the app: route to client learned"); }

    auto req = [&](const Client& c, uint32_t ts, const uint8_t* body, int blen, uint8_t ptype) {
        uint8_t data[200]; memcpy(data, &ts, 4); memcpy(data + 4, body, blen);
        uint8_t pl[220]; int pn = mk_dgram(pl, c, data, 4 + blen);
        uint8_t pk[255]; int n = mk_pkt(pk, (ptype << 2) | ROUTE_DIRECT, NULL, 0, pl, pn);
        clearq(); on_receive(pk, n, 20);
    };

    // ── status request
    { uint8_t b[] = { REQ_TYPE_GET_STATUS, 0, 0, 0, 0 };
      uint32_t ts = ts_now++; req(a, ts, b, sizeof(b), PT_REQ);
      Pkt p; uint8_t d[200]; int n = open_reply(last_q(), a, p, d);
      uint32_t tag, up; memcpy(&tag, d, 4); memcpy(&up, d + 4 + 20, 4);
      uint16_t bat; memcpy(&bat, d + 4, 2);
      CHECK(n >= 4 + 52 && p.ptype == PT_RESPONSE && p.route == ROUTE_DIRECT && p.hash_count == 1 && p.path[0] == hop,
            "status: RESPONSE sent direct along the learned path");
      CHECK(tag == ts && up == uptime_s() && bat > 3000 && bat < 3600, "status: tag, uptime and battery fields in place");
      req(a, ts, b, sizeof(b), PT_REQ);
      CHECK(queued() == 0, "status: replayed request ignored"); }

    // ── telemetry (Cayenne LPP voltage + temperature)
    { uint8_t b[] = { REQ_TYPE_GET_TELEMETRY_DATA, 0, 0, 0, 0 };
      req(a, ts_now++, b, sizeof(b), PT_REQ);
      Pkt p; uint8_t d[200]; open_reply(last_q(), a, p, d);
      CHECK(d[4] == 1 && d[5] == 116 && d[8] == 1 && d[9] == 103, "telemetry: LPP voltage + temperature on channel 1"); }

    // ── neighbours: a zero-hop repeater advert gets listed
    { uint8_t sk[32], pkey[32]; for (int i = 0; i < 32; i++) sk[i] = (uint8_t)(i * 9 + 4); Ed25519::derivePublicKey(pkey, sk);
      uint32_t ts = clock_now(); uint8_t pl[105]; memcpy(pl, pkey, 32); memcpy(pl + 32, &ts, 4);
      uint8_t app[] = { 0x82, 'N', 'b', 'r', '1' }; memcpy(pl + 100, app, 5);
      uint8_t m[41]; memcpy(m, pl, 36); memcpy(m + 36, app, 5); Ed25519::sign(pl + 36, sk, pkey, m, 41);
      uint8_t pk[200]; pk[0] = (PT_ADVERT << 2) | ROUTE_DIRECT; pk[1] = 0; memcpy(pk + 2, pl, 105); on_receive(pk, 107, -22);
      fake_ms += 5000;
      uint8_t b[] = { REQ_TYPE_GET_NEIGHBOURS, 0, 10, 0, 0, 0, 6, 1, 2, 3, 4 };
      req(a, ts_now++, b, sizeof(b), PT_REQ);
      Pkt p; uint8_t d[200]; int n = open_reply(last_q(), a, p, d);
      int16_t total, res; memcpy(&total, d + 4, 2); memcpy(&res, d + 6, 2);
      uint32_t ago; memcpy(&ago, d + 8 + 6, 4);
      CHECK(n > 0 && total == 1 && res == 1 && !memcmp(d + 8, pkey, 6) && ago >= 4 && ago <= 6 && (int8_t)d[18] == -22,
            "neighbours: key prefix, heard-ago and SNR"); }

    // ── remote CLI (TXT_MSG, CLI_DATA)
    auto rcli = [&](const Client& c, const char* cmd, uint8_t txt_type) -> std::string {
        uint8_t b[160]; b[0] = txt_type << 2; strcpy((char*)b + 1, cmd);
        req(c, ts_now++, b, 1 + strlen(cmd), PT_TXT_MSG);
        for (int i = 0; i < TXQ_SIZE; i++) {
            if (!txq[i].used) continue;
            Pkt p; uint8_t d[220]; int n = open_reply(&txq[i], c, p, d);
            if (n > 5 && p.ptype == PT_TXT_MSG && (d[4] >> 2) == TXT_TYPE_CLI_DATA) { d[n] = 0; return std::string((char*)d + 5); }
        }
        return "<none>";
    };
    CHECK(rcli(a, "get name", 1) == std::string("> ") + cfg.name, "remote CLI: get name");
    CHECK(rcli(a, "set name Hilltop", 1) == "OK" && !strcmp(cfg.name, "Hilltop"), "remote CLI: set name (saved)");
    CHECK(rcli(a, "ver", 1).find("Spectra-Cascadia " FW_VERSION) == 0, "remote CLI: ver");
    CHECK(rcli(a, "get name", 3) == std::string("> ") + cfg.name, "remote CLI: TXT_TYPE_CLI_COMMAND (3) accepted (1.18)");
    CHECK(rcli(a, "get name", 2) == "<none>", "remote CLI: signed plain text is not a command");
    { std::string r = rcli(a, "power", 1);
      CHECK(r.find("batt:") == 0 && r.find(" mV usb:n/a solar_chg:n/a ext:no charger:no") != std::string::npos,
            "power: upstream 1.18 reply format"); }
    CHECK(cli("set af 9.5") == "ERROR: af must be 0-9" && cli("set af 9") == "OK" && cli("get af") == "> 9",
          "af range 0-9 with upstream error text");
    cli("set af 1");
    CHECK(rcli(a, "get prv.key", 1) == "Error: USB console only", "remote CLI: private key can't be read over the air");
    CHECK(rcli(a, "set prv.key 00", 1) == "Error: USB console only", "remote CLI: private key can't be set over the air");
    CHECK(rcli(a, "erase", 1) == "Error: USB console only", "remote CLI: erase refused");
    { uint32_t before = clock_now();
      std::string r = rcli(a, "clock sync", 1);
      CHECK(r.find("OK - clock set") == 0 && clock_now() >= ts_now - 2 && clock_now() > before, "remote CLI: clock sync takes the app's time"); }
    CHECK(rcli(a, "password swordfish", 1) == "password now: swordfish", "remote CLI: change admin password");
    { std::string r = rcli(a, "reboot", 1);
      CHECK(r == "OK - rebooting" && xl_reboot_at && !reboot_pending, "remote CLI: reboot is deferred so the reply goes out");
      xl_reboot_at = 0; }

    // legacy plain-text CLI gets an ACK = sha256(ts+flags+text, client pub)[0:4]
    { uint32_t ts = ts_now; uint8_t b[32]; b[0] = 0; strcpy((char*)b + 1, "clock");
      rcli(a, "clock", 0);
      uint8_t raw[40]; memcpy(raw, &ts, 4); memcpy(raw + 4, b, 6);
      uint8_t ack[4]; SHA256 h; h.reset(); h.update(raw, 4 + 1 + 5); h.update(a.pub, 32); h.finalize(ack, 4);
      bool found = false;
      for (int i = 0; i < TXQ_SIZE; i++) {
          Pkt p; if (txq[i].used && parse(txq[i].buf, txq[i].len, p) && p.ptype == PT_ACK && !memcmp(p.payload, ack, 4)) found = true;
      }
      CHECK(found, "legacy plain CLI: ACK with upstream's hash"); }

    // ── guest
    { Client g; mk_client(g, 9);
      login(g, "visitor", ts_now++, false);
      Pkt p; uint8_t d[200]; int n = open_reply(last_q(), g, p, d);
      CHECK(n >= 13 && p.ptype == PT_RESPONSE && d[6] == 0 && d[7] == 0, "guest login (direct): RESPONSE, not admin");
      CHECK(rcli(g, "get name", 1) == "<none>", "guest: CLI ignored");
      uint8_t b[] = { REQ_TYPE_GET_ACCESS_LIST, 0, 0 };
      req(g, ts_now++, b, sizeof(b), PT_REQ);
      CHECK(queued() == 0, "guest: access list refused");
      req(a, ts_now++, b, sizeof(b), PT_REQ);
      uint8_t d2[200]; int n2 = open_reply(last_q(), a, p, d2);
      CHECK(n2 >= 4 + 14 && !memcmp(d2 + 4, a.pub, 6) && d2[10] == 3 && !memcmp(d2 + 11, g.pub, 6) && d2[17] == 0,
            "admin: access list shows admin + guest");
      // 1.18.0.1: guest sessions, login history, guest switch
      char ghx[65]; to_hex(ghx, g.pub, 32);
      std::string gl = rcli(a, "get guests", 1);
      CHECK(gl.find("Guests 1/1 (1)\n") == 0 && gl.find(ghx) != std::string::npos && gl.find(" last=") != std::string::npos,
            "get guests: one full key per page, last activity");
      CHECK(rcli(a, "get guests 2", 1) == "Err - guest page range: 1-1" && rcli(a, "get guests x", 1) == "Err - usage: get guests [page]",
            "get guests: page checks");
      std::string ll = rcli(a, "get logins", 1);
      char gp[13]; memcpy(gp, ghx, 12); gp[12] = 0;
      CHECK(ll.find("Logins 1/") == 0 && ll.find(std::string("\n") + gp + " n=1 last=") != std::string::npos
            && ll.find(" accepted") != std::string::npos, "get logins: newest first, 12-hex key prefix, count, result");
      login(g, "", ts_now++, false);
      CHECK(queued() == 0, "a cached guest can't come back with a blank password (guest password set)");
      CHECK(xl_bad == 0, "a blank password doesn't count toward the lockout");
      login(g, "wrong", ts_now++, false);
      CHECK(queued() == 0 && rcli(a, "get logins", 1).find(std::string("\n") + gp + " n=3 last=") != std::string::npos
            && rcli(a, "get logins", 1).find("wrong-password") != std::string::npos, "wrong guest password recorded, same row counted up");
      login(g, "visitor", ts_now++, false);
      CHECK(queued() == 1, "guest logs in again with the password"); clearq();
      CHECK(rcli(a, "set guest off", 1) == "OK - guest off" && !xl_find(g.pub), "set guest off ends guest sessions");
      login(g, "visitor", ts_now++, false);
      CHECK(queued() == 0 && rcli(a, "get logins", 1).find("guests-disabled") != std::string::npos, "guests off: guest password refused, recorded");
      CHECK(rcli(a, "get guests", 1) == "Guests: empty", "no guests listed");
      CHECK(rcli(a, "set guest on", 1) == "OK - guest on", "guest on again (remote)");
      login(g, "visitor", ts_now++, false); clearq();
      cli("set guest.password "); cli("set guest off"); login(g, "", ts_now++, false);
      CHECK(queued() == 0, "guest off + blank guest password: still refused");
      cli("set guest on"); login(g, "", ts_now++, false);
      CHECK(queued() == 1, "guest on + blank guest password: open guest access (as Halo Keymind Cascade)");
      clearq(); cli("set guest.password visitor"); }

    // ── official MeshCore 1.19: read-only password, distinct passwords, shared-password logins
    { std::string adm = auth.admin_pw;
      CHECK(cli("get ro.password") == "> ", "1.19: ro.password empty by default (read-only logins off)");
      CHECK(cli("set ro.password visitor") == "Error, must differ from admin and guest passwords"
            && cli((std::string("set ro.password ") + adm).c_str()) == "Error, must differ from admin and guest passwords",
            "1.19: ro.password must differ from the admin and guest passwords (upstream reply)");
      CHECK(cli("set ro.password reader") == "OK" && cli("get ro.password") == "> reader", "1.19: set/get ro.password");
      CHECK(cli("set guest.password reader") == "Error, must differ from admin and ro passwords"
            && cli((std::string("set guest.password ") + adm).c_str()) == "Error, must differ from admin and ro passwords"
            && !strcmp(auth.guest_pw, "visitor"), "1.19: guest.password must differ from the admin and ro passwords");
      CHECK(cli("password reader") == "Error, must differ from guest and ro passwords"
            && cli("password visitor") == "Error, must differ from guest and ro passwords"
            && cli("set password visitor") == "Error, must differ from guest and ro passwords"
            && auth.admin_pw == adm, "1.19: admin password must differ from the guest and ro passwords");
      CHECK(ro.magic == RO_MAGIC && !strcmp(((const ConfigRo*)RO_ADDR)->ro_pw, "reader"), "1.19: ro.password saved in the settings page");

      Client r; mk_client(r, 41);
      login(r, "reader", ts_now++, false);
      Pkt p; uint8_t d[200]; int n = open_reply(last_q(), r, p, d);
      CHECK(n >= 13 && d[6] == 0 && d[7] == PERM_ACL_READ_ONLY, "1.19: read-only password logs in with perms 1 (not admin)");
      CHECK(rcli(r, "get name", 1) == "<none>", "1.19: read-only login gets no CLI");
      { uint8_t b[] = { REQ_TYPE_GET_STATUS, 0, 0, 0, 0 }; req(r, ts_now++, b, sizeof(b), PT_REQ);
        CHECK(queued() == 1, "1.19: read-only login can read status"); }
      xl_acl_save();
      CHECK(xl_find(r.pub) && xl_find(r.pub)->shared && fake_acl[2] == 1, "1.19: read-only login is never saved (only the admin is)");
      login(r, "", ts_now++, false);
      CHECK(queued() == 0, "1.19: a read-only login can't come back with a blank password");

      login(a, "visitor", ts_now++, false);
      n = open_reply(last_q(), a, p, d);
      CHECK(n >= 13 && d[7] == PERM_ACL_ADMIN && xl_find(a.pub)->perms == PERM_ACL_ADMIN && !xl_find(a.pub)->shared,
            "1.19: an admin logging in with the guest password stays admin (shared passwords don't change saved entries)");
      login(a, adm.c_str(), ts_now++, false); clearq();

      CHECK(cli("set ro.password") == "OK" && cli("get ro.password") == "> ", "1.19: 'set ro.password' with no value clears it");
      login(r, "reader", ts_now++, false);
      CHECK(queued() == 0, "1.19: no read-only password: read-only login refused"); }

    // ── official MeshCore 1.19 security patch: CLI reply echo, text validation, separate REQ counter
    { // our CLI reply, captured and sent back with the two hash bytes swapped
      clock_set(ts_now + 50);                                         // our reply's timestamp is ahead of the app's
      uint8_t b[16]; b[0] = TXT_TYPE_CLI_DATA << 2; strcpy((char*)b + 1, "get name");
      req(a, ts_now++, b, 9, PT_TXT_MSG);
      TxItem* t = last_q(); Pkt p;
      CHECK(t && parse(t->buf, t->len, p) && p.ptype == PT_TXT_MSG, "echo: CLI reply queued");
      uint8_t pl[200]; memcpy(pl, p.payload, p.payload_len); pl[0] = p.payload[1]; pl[1] = p.payload[0];
      int pn = p.payload_len;
      uint8_t pk[255]; int n = mk_pkt(pk, (PT_TXT_MSG << 2) | ROUTE_DIRECT, NULL, 0, pl, pn);
      clearq(); on_receive(pk, n, 20);
      CHECK(queued() == 0, "1.19 sec: our own CLI reply sent back is not run as a command");
      memset(xl_echo, 0, sizeof(xl_echo));
      Pkt e; parse(pk, n, e); clearq(); xl_handle_for_us(e, 20, -1);   // (past the duplicate filter)
      CHECK(queued() == 1, "(without the guard the echoed reply would have run)");
      ts_now = clock_now() + 10;

      xl_err_flags = 0;
      CHECK(rcli(a, "get \xff name", 1) == "<none>" && (xl_err_flags & ERR_EVENT_DIAG1), "1.19 sec: CLI text that isn't UTF-8 refused, flagged");
      CHECK(rcli(a, "get\x01name", 1) == "<none>", "1.19 sec: control characters refused");
      CHECK(rcli(a, "get\tname", 1) != "<none>" && rcli(a, "set owner.info Caf\xc3\xa9", 1) == "OK", "1.19 sec: tab and UTF-8 text accepted");
      uint8_t s[] = { REQ_TYPE_GET_STATUS, 0, 0, 0, 0 };
      req(a, ts_now++, s, sizeof(s), PT_REQ);
      uint8_t d[200]; int m = open_reply(last_q(), a, p, d); uint16_t ev; memcpy(&ev, d + 44, 2);
      CHECK(m >= 56 && ev == ERR_EVENT_DIAG1, "1.19 sec: status err_events reports the DIAG1 flag");

      uint8_t c2[16]; c2[0] = TXT_TYPE_CLI_DATA << 2; strcpy((char*)c2 + 1, "get name");
      req(a, ts_now + 1000, c2, 9, PT_TXT_MSG);                      // CLI text far ahead…
      req(a, ts_now++, s, sizeof(s), PT_REQ);                         // …doesn't block a request
      CHECK(queued() == 1, "1.19 sec: requests keep their own replay counter (last_req_timestamp)");
      ts_now += 2000; }

    // ── official MeshCore 1.19: a full access list never loses an admin
    { auto hexkey = [](uint8_t k) { char h[65]; uint8_t b[32]; for (int i = 0; i < 32; i++) b[i] = (uint8_t)(k * 17 + i * 3 + 7); to_hex(h, b, 32); return std::string(h); };
      std::string last;
      for (int k = 100; k < 100 + XL_MAX_CLIENTS + 2; k++) last = cli(("setperm " + hexkey(k) + " 3").c_str());
      int admins = 0; for (int i = 0; i < XL_MAX_CLIENTS; i++) admins += xl_clients[i].perms == PERM_ACL_ADMIN;
      CHECK(admins == XL_MAX_CLIENTS && xl_find(a.pub) && last == "Err - invalid params", "1.19: setperm into a list full of admins refused, no admin evicted");
      Client z; mk_client(z, 42);
      login(z, auth.admin_pw, ts_now++, false);
      CHECK(queued() == 0 && !xl_find(z.pub), "1.19: admin-password login from a new key can't evict an admin");
      XlClient* f = NULL; for (int i = 0; i < XL_MAX_CLIENTS; i++) if (&xl_clients[i] != xl_find(a.pub)) { f = &xl_clients[i]; break; }
      char fh[65]; to_hex(fh, f->pub, 32);
      CHECK(cli((std::string("setperm ") + fh + " 1").c_str()) == "OK" && f->perms == PERM_ACL_READ_ONLY && !f->shared, "setperm read-only (saved)");
      login(z, "visitor", ts_now++, false);
      CHECK(queued() == 0 && !xl_find(z.pub) && f->perms == PERM_ACL_READ_ONLY, "1.19: a guest login never evicts a saved entry");
      login(z, auth.admin_pw, ts_now++, false);
      CHECK(queued() == 1 && xl_find(z.pub) && xl_find(z.pub)->perms == PERM_ACL_ADMIN, "1.19: an admin login evicts the saved non-admin");
      for (int i = 0; i < XL_MAX_CLIENTS; i++)                         // back to just the app admin
          if (xl_clients[i].perms != 0xFF && memcmp(xl_clients[i].pub, a.pub, 32)) xl_clients[i].perms = 0xFF;
      xl_acl_save(); clearq(); }

    // ── official MeshCore 1.19: a received packet whose LoRa header has no CRC is an error
    { Client q; mk_client(q, 43);
      uint8_t pl[40]; for (int i = 0; i < 40; i++) pl[i] = (uint8_t)(i * 7 + 3);
      radio.rx_len = mk_pkt(radio.rx_buf, (PT_TXT_MSG << 2) | ROUTE_FLOOD, &hop, 1, pl, 40);
      uint32_t rx0 = stat_rx, err0 = stat_rx_err;
      radio.m->crc_reg = 0; radio.irq = RADIOLIB_SX126X_IRQ_RX_DONE; clearq(); loop(); radio.irq = 0;
      CHECK(stat_rx == rx0 && stat_rx_err == err0 + 1 && queued() == 0, "1.19: no-CRC packet counted as a receive error, not forwarded");
      radio.m->crc_reg = 0x10; pl[0] ^= 1;
      radio.rx_len = mk_pkt(radio.rx_buf, (PT_TXT_MSG << 2) | ROUTE_FLOOD, &hop, 1, pl, 40);
      radio.irq = RADIOLIB_SX126X_IRQ_RX_DONE; loop(); radio.irq = 0;
      CHECK(stat_rx == rx0 + 1 && stat_rx_err == err0 + 1, "1.19: packet with CRC received normally");
      radio.rx_len = 0; clearq(); }

    // ── anonymous clock query (BASIC), answered along the supplied reply path
    { Client s; mk_client(s, 22);
      uint32_t ts = ts_now++; uint8_t data[16]; memcpy(data, &ts, 4); data[4] = ANON_REQ_TYPE_BASIC; data[5] = 1; data[6] = 0x42;
      uint8_t pl[120]; pl[0] = own_pubkey[0]; memcpy(pl + 1, s.pub, 32);
      int pn = 33 + c_enc(s.ss, pl + 33, data, 7);
      uint8_t pk[200]; int n = mk_pkt(pk, (PT_ANON_REQ << 2) | ROUTE_DIRECT, NULL, 0, pl, pn);
      clearq(); on_receive(pk, n, 20);
      Pkt p; uint8_t d[64]; int m = open_reply(last_q(), s, p, d);
      uint32_t tag, now; memcpy(&tag, d, 4); memcpy(&now, d + 4, 4);
      CHECK(m >= 9 && p.route == ROUTE_DIRECT && p.path[0] == 0x42 && tag == ts && now == clock_now(), "anonymous clock query"); }


    // ── the app's settings screen: "XX|" tags reflected, every key it reads answers
    { auto app_cmd = [&](const char* c) { std::string t = std::string("3F|") + c; std::string r = rcli(a, t.c_str(), 1);
                                          return r.compare(0, 3, "3F|") == 0 ? r.substr(3) : std::string("<no tag> ") + r; };
      CHECK(app_cmd("get name") == "> Hilltop", "app tag: '3F|get name' -> '3F|> Hilltop'");
      CHECK(app_cmd("erase") == "Error: USB console only", "app tag can't smuggle erase past the USB-only check");
      CHECK(app_cmd("get prv.key") == "Error: USB console only", "app tag can't read the private key");
      const char* keys[] = { "name", "radio", "tx", "repeat", "allow.read.only", "radio.rxgain", "multi.acks", "owner.info",
                             "lat", "lon", "loop.detect", "dutycycle", "advert.interval", "flood.advert.interval", "flood.max",
                             "path.hash.mode", "txdelay", "direct.txdelay", "int.thresh", "agc.reset.interval" };
      int good = 0;
      for (const char* k : keys) { std::string r = app_cmd((std::string("get ") + k).c_str()); if (r.compare(0, 1, ">") == 0) good++; else printf("      get %s -> %s\n", k, r.c_str()); }
      CHECK(good == 20, "all 20 settings-screen keys answer '> value'");
      CHECK(app_cmd("get dutycycle") == "> 50.0%", "dutycycle derived from af (af 1.0 = 50%)");
      CHECK(app_cmd("set dutycycle 25").find("OK - 25.0%") == 0 && cli("get af") == "> 3", "set dutycycle 25 -> af 3");
      CHECK(app_cmd("set owner.info Jade|CascadiaMesh") == "OK" && app_cmd("get owner.info") == "> Jade|CascadiaMesh",
            "owner.info round trip ('|' = newline)");
      CHECK(!strcmp(app.owner_info, "Jade\nCascadiaMesh"), "owner.info stored with a newline");
      CHECK(app_cmd("set radio.rxgain on") == "OK" && radio.boosted && app_cmd("get radio.rxgain") == "> on", "radio.rxgain on applies boosted gain");
      CHECK(app_cmd("set int.thresh 14") == "OK" && app.int_thresh == 14, "int.thresh");
      CHECK(app_cmd("set agc.reset.interval 30") == "OK - interval rounded to 28", "agc.reset.interval rounds to 4 s like upstream");
      CHECK(app_cmd("set allow.read.only on") == "OK" && app_cmd("set multi.acks 1") == "OK", "allow.read.only / multi.acks stored");
      CHECK(app_cmd("set lat 47.6062") == "OK" && app_cmd("get lat") == "> 47.6062", "lat round trip");
      CHECK(app_cmd("set radio 910.525,62.5,7,5").find("OK") == 0, "set radio in the app's format");
      CHECK(app_cmd("neighbors").find(":") == 8, "neighbors CLI: key:secs:snr");
      setup();
      CHECK(!strcmp(app.owner_info, "Jade\nCascadiaMesh") && app.rxgain && radio.boosted && app.agc_s == 28 && app.int_thresh == 14,
            "app settings survive reboot (rx gain re-applied)");
      CHECK(cli("set agc.reset.interval 5000") == "OK - interval rounded to 1020" && app.agc_s == 1020,
            "agc.reset.interval clamps to 1020 s like upstream 1.18");
      cli("set agc.reset.interval 28");
      xl_init();
      login(a, "swordfish", ts_now++, false); clearq(); }


    // multi.acks 1: a forwarded direct ACK goes out as a multipart ACK, then the plain ACK 300 ms later
    { clearq();
      uint8_t pk[] = { (PT_ACK<<2)|ROUTE_DIRECT, 0x02, own_pubkey[0], 0x66, 0x11,0x22,0x33,0x44 };
      on_receive(pk, sizeof(pk), 0);
      TxItem *mp = nullptr, *ack = nullptr;
      for (int i = 0; i < TXQ_SIZE; i++) if (txq[i].used) { if ((txq[i].buf[0] >> 2) == PT_MULTIPART) mp = &txq[i]; else ack = &txq[i]; }
      CHECK(queued() == 2 && mp && ack && mp->buf[1] == 1 && mp->buf[2] == 0x66 && mp->buf[3] == ((1 << 4) | PT_ACK)
            && !memcmp(mp->buf + 4, pk + 4, 4) && ack->buf[0] == ((PT_ACK<<2)|ROUTE_DIRECT) && !memcmp(ack->buf + 3, pk + 4, 4)
            && ack->due - mp->due == 300,
            "multi.acks 1: multipart ACK (remaining=1), the plain ACK 300 ms after it");
      app.multi_acks = 0; clearq();
      uint8_t pk2[] = { (PT_ACK<<2)|ROUTE_DIRECT, 0x02, own_pubkey[0], 0x66, 0x55,0x66,0x77,0x88 };
      on_receive(pk2, sizeof(pk2), 0);
      CHECK(queued() == 1, "multi.acks 0: just the plain ACK"); clearq(); }

    // AGC reset fires on schedule
    { int s0 = radio.sleeps; fake_ms += 29000; loop(); CHECK(radio.sleeps == s0 + 1, "agc.reset.interval: radio warm-reset on schedule"); clearq(); }

    // owner info in the anonymous owner query
    { Client s; mk_client(s, 23);
      uint32_t ts = ts_now++; uint8_t data[16]; memcpy(data, &ts, 4); data[4] = ANON_REQ_TYPE_OWNER; data[5] = 0;
      uint8_t pl[120]; pl[0] = own_pubkey[0]; memcpy(pl + 1, s.pub, 32);
      int pn = 33 + c_enc(s.ss, pl + 33, data, 6);
      uint8_t pk[200]; int n = mk_pkt(pk, (PT_ANON_REQ << 2) | ROUTE_DIRECT, NULL, 0, pl, pn);
      clearq(); on_receive(pk, n, 20);
      Pkt p; uint8_t d[200]; int m = open_reply(last_q(), s, p, d);
      d[m > 0 ? m : 0] = 0;
      CHECK(m > 8 && !strncmp((char*)d + 8, "Hilltop\nJade\nCascadiaMesh", 25), "anonymous owner query: name + owner info"); clearq(); }


    // ── v2.5: admin list survives reboot (admins only, as upstream ClientACL)
    { CHECK(xl_acl_dirty_at != 0 || xl_find(a.pub), "admin login marks the list for saving");
      fake_ms += 6000; loop(); clearq();
      CHECK(xl_acl_dirty_at == 0 && fake_acl[0] == ACL_MAGIC, "admin list written to its flash page after 5 s");
      setup();
      XlClient* c = xl_find(a.pub);
      CHECK(c && c->perms == PERM_ACL_ADMIN, "admin still known after reboot");
      Client g2; mk_client(g2, 9);
      CHECK(!xl_find(g2.pub), "guests are not kept across reboot");
      CHECK(rcli(a, "get name", 1) == "> Hilltop", "admin's CLI works after reboot without logging in again");
      Client b; mk_client(b, 40);
      char cmd[120]; char hx[65]; to_hex(hx, b.pub, 32); sprintf(cmd, "setperm %s 3", hx);
      CHECK(cli(cmd) == "OK" && xl_find(b.pub) && xl_find(b.pub)->perms == PERM_ACL_ADMIN, "setperm adds an admin by key");
      CHECK(rcli(b, "get name", 1) == "> Hilltop", "setperm admin can use the CLI without a password");
      hx[8] = 0; sprintf(cmd, "setperm %s 0", hx);
      CHECK(cli(cmd) == "OK" && !xl_find(b.pub), "setperm ... 0 removes (prefix ok)");
      CHECK(rcli(a, "get acl", 1) == "Error: USB console only", "get acl is USB only");
      Serial1.out.clear(); cli("get acl");
      to_hex(hx, a.pub, 32);
      CHECK(Serial1.out.find(std::string("03 ") + hx) != std::string::npos, "get acl lists the admin"); clearq(); }

    // ── v2.5: 128 neighbours (8-byte prefixes)
    { memset(xl_nb, 0, sizeof(xl_nb));
      uint8_t pk[32];
      for (int i = 0; i < 130; i++) { memset(pk, 0, 32); pk[0] = 0x10; pk[1] = (uint8_t)i; pk[2] = (uint8_t)(i >> 8); fake_ms += 1000; xl_note_neighbour(pk, (int8_t)(i & 63)); }
      int n = 0; for (int i = 0; i < XL_MAX_NEIGHB; i++) if (xl_nb[i].heard_up) n++;
      CHECK(n == 128 && sizeof(XlNeighbour) == 16, "128 neighbours, 16 bytes each");
      bool oldest_gone = true; for (int i = 0; i < XL_MAX_NEIGHB; i++) if (xl_nb[i].heard_up && xl_nb[i].pfx[1] < 2 && !xl_nb[i].pfx[2]) oldest_gone = false;
      CHECK(oldest_gone, "full table replaces the least recently heard");
      uint8_t b[] = { REQ_TYPE_GET_NEIGHBOURS, 0, 26, 100, 0, 0, 4, 9, 9, 9, 9 };
      req(a, ts_now++, b, sizeof(b), PT_REQ);
      Pkt p; uint8_t d[200]; int m = open_reply(last_q(), a, p, d);
      int16_t total, res; memcpy(&total, d + 4, 2); memcpy(&res, d + 6, 2);
      CHECK(m > 0 && total == 128 && res == 14, "neighbours REQ pages past 100 (offset 100 of 128)");
      std::string nl = rcli(a, "neighbors", 1);
      CHECK(nl.compare(0, 9, "10810000:") == 0, "neighbors CLI newest first");
      CHECK(rcli(a, "neighbor.remove 108100", 1) == "OK" && rcli(a, "neighbors", 1).compare(0, 9, "10800000:") == 0, "neighbor.remove by prefix");
      clearq(); }

    // ── v2.5: discover.neighbors (zero-hop CONTROL, upstream format)
    { std::string r = rcli(a, "discover.neighbors", 1);
      TxItem* t = nullptr; for (int i = 0; i < TXQ_SIZE; i++) if (txq[i].used && (txq[i].buf[0] >> 2) == PT_CONTROL) t = &txq[i];
      CHECK(r == "OK - Discover sent" && t && t->buf[0] == ((PT_CONTROL << 2) | ROUTE_DIRECT) && t->buf[1] == 0
            && t->buf[2] == 0x80 && t->buf[3] == 4 && t->len == 12, "discover request: zero-hop CONTROL 0x80, repeaters filter");
      uint32_t tag; memcpy(&tag, t->buf + 4, 4);
      clearq();
      uint8_t other[32]; for (int i = 0; i < 32; i++) other[i] = 0xC0 + i;
      uint8_t pk[50]; pk[0] = (PT_CONTROL << 2) | ROUTE_DIRECT; pk[1] = 0; pk[2] = 0x92; pk[3] = 12; memcpy(pk + 4, &tag, 4); memcpy(pk + 8, other, 32);
      on_receive(pk, 40, -9);
      bool found = false; for (int i = 0; i < XL_MAX_NEIGHB; i++) if (xl_nb[i].heard_up && !memcmp(xl_nb[i].pfx, other, 8) && xl_nb[i].snr4 == -9) found = true;
      CHECK(found, "discover response adds the neighbour");
      memset(xl_nb, 0, sizeof(xl_nb)); pk[4] ^= 1; on_receive(pk, 40, -9);
      found = false; for (int i = 0; i < XL_MAX_NEIGHB; i++) if (xl_nb[i].heard_up) found = true;
      CHECK(!found, "response with a wrong tag ignored");
      // answering someone else's discover
      uint8_t rq[14] = { (PT_CONTROL << 2) | ROUTE_DIRECT, 0, 0x80, 4, 0xDE, 0xAD, 0xBE, 0xEF, 0, 0, 0, 0 };
      clearq(); on_receive(rq, 12, 22);
      TxItem* rs = last_q();
      CHECK(rs && rs->buf[2] == (0x90 | 2) && (int8_t)rs->buf[3] == 22 && !memcmp(rs->buf + 4, rq + 4, 4)
            && !memcmp(rs->buf + 8, own_pubkey, 32) && rs->len == 40, "answers a discover request with our key and the SNR");
      rq[2] = 0x81; clearq(); on_receive(rq, 12, 22); rs = last_q();
      CHECK(rs && rs->len == 2 + 14, "prefix_only request gets an 8-byte key");
      for (int i = 0; i < 4; i++) { clearq(); on_receive(rq, 12, 22); }
      CHECK(queued() == 0, "discover answers rate-limited (4 per 2 min)");
      fake_ms += 121000; clearq(); rq[3] = 0x02; on_receive(rq, 12, 22);
      CHECK(queued() == 0, "discover for other node types ignored"); clearq();
      uint8_t sa = cfg.advert_interval_min, sf = cfg.flood_advert_h;
      cfg.advert_interval_min = 0; cfg.flood_advert_h = 0; rq[3] = 0x04; rq[4] ^= 1;
      on_receive(rq, 12, 22);
      CHECK(queued() == 0, "adverts off (hidden node): discover not answered (1.18)"); clearq();
      cfg.flood_advert_h = sf; rq[4] ^= 2; on_receive(rq, 12, 22);
      CHECK(queued() == 1, "flood adverts on: discover answered again"); clearq();
      // 1.18.0.4: discovery.node.responses / discovery.region.responses (Halo Keymind Cascade 1.18.0.2)
      fake_ms += 121000;
      CHECK(cli("get discovery.node.responses") == "> on" && cli("get discovery.region.responses") == "> on",
            "discovery responses: both on by default");
      CHECK(cli("set discovery.node.responses maybe") == "Err - use get discovery.node.responses or set discovery.node.responses on|off",
            "discovery.node.responses: on or off only (upstream text)");
      CHECK(cli("set discovery.node.responses off") == "OK - discovery.node.responses off"
            && cli("get discovery.node.responses") == "> off" && bp.disc_off == 1, "set discovery.node.responses off");
      rq[4] ^= 4; on_receive(rq, 12, 22);
      CHECK(queued() == 0, "node responses off: discover not answered"); clearq();
      auto regions_q = [&]() { Client s; mk_client(s, 24);
          uint32_t ts = ts_now++; uint8_t data[16]; memcpy(data, &ts, 4); data[4] = ANON_REQ_TYPE_REGIONS; data[5] = 0;
          uint8_t pl[120]; pl[0] = own_pubkey[0]; memcpy(pl + 1, s.pub, 32);
          int pn = 33 + c_enc(s.ss, pl + 33, data, 6);
          uint8_t pk2[200]; int n = mk_pkt(pk2, (PT_ANON_REQ << 2) | ROUTE_DIRECT, NULL, 0, pl, pn);
          clearq(); on_receive(pk2, n, 20); int q = queued(); clearq(); return q; };
      CHECK(regions_q() == 1, "node responses off: region query still answered (independent)");
      CHECK(cli("set discovery.region.responses off") == "OK - discovery.region.responses off" && bp.disc_off == 3,
            "set discovery.region.responses off");
      CHECK(regions_q() == 0, "region responses off: anonymous region query not answered");
      cli("set discovery.node.responses on");
      rq[4] ^= 8; on_receive(rq, 12, 22);
      CHECK(queued() == 1 && bp.disc_off == 2, "node responses on again: discover answered"); clearq();
      CHECK(cli("set discovery.region.responses on") == "OK - discovery.region.responses on" && regions_q() == 1 && bp.disc_off == 0,
            "region responses on again");
      cfg.advert_interval_min = sa; }

    // ── 1.18: MACThenDecrypt rejects ciphertext that isn't whole AES blocks
    { uint8_t key[32]; for (int i = 0; i < 32; i++) key[i] = (uint8_t)(i * 7 + 1);
      uint8_t pt[16] = "spectra-cascadi", ct[64], out[64];
      int n = encrypt_then_mac(key, ct, pt, 16);
      CHECK(n == 18 && mac_then_decrypt(key, out, ct, n) == 16 && !memcmp(out, pt, 16), "mac_then_decrypt: aligned ciphertext ok");
      ct[18] = 0x5A; SHA256 sha; sha.resetHMAC(key, 32); sha.update(ct + 2, 17); sha.finalizeHMAC(key, 32, ct, 2);
      CHECK(mac_then_decrypt(key, out, ct, 19) == 0, "mac_then_decrypt: valid MAC over 17 bytes still rejected"); }

    // ── v2.5: reset reason
    { fake_csr = (1UL << 29); Serial1.out.clear(); setup();
      bool shown = Serial1.out.find("Last reset: watchdog") != std::string::npos;
      CHECK(cli("get reset.reason") == "> watchdog (watchdog resets since power-on: 1)" && shown, "watchdog reset reported");
      fake_csr = (1UL << 29); setup();
      CHECK(cli("get reset.reason").find("watchdog resets since power-on: 2") != std::string::npos, "watchdog resets counted");
      cli("reboot"); fake_csr = (1UL << 28); setup();
      CHECK(cli("get reset.reason") == "> reboot command (watchdog resets since power-on: 2)", "reboot command recognised");
      fake_csr = (1UL << 27) | (1UL << 26); setup();
      CHECK(cli("get reset.reason") == "> power-on / brownout (watchdog resets since power-on: 0)", "power-on resets the count");
      xl_init(); login(a, "swordfish", ts_now++, false); clearq(); }

    // ── region def / load (XL)
    { while (cfg.num_regions) { char b[40]; sprintf(b, "region remove %s", cfg.regions[cfg.num_regions - 1]); cli(b); }
      std::string d = cli("region def pnw or|pnw wa");
      CHECK(cli("region get or") == " or (pnw) F" && cli("region get wa") == " wa (pnw) F", "region def: chain with |jump");
      Serial1.out.clear();
      cli("region load");
      Serial1.in = std::string(" cascadia F\r  wa\r   tacoma F\r  or F\r\r"); cli_poll();
      CHECK(Serial1.out.find("OK - loaded 4 regions") != std::string::npos, "region load: indented lines, blank line ends");
      CHECK(cli("region get tacoma") == " tacoma (wa) F" && cli("region get wa") == " wa (cascadia) F"
            && region_find("se-wa") < 0, "region load replaced the map (existing flags kept)");
      cli("region allowf *"); cli("region save");
      setup();
      CHECK(cli("region get tacoma") == " tacoma (wa) F", "hierarchy survives reboot"); }


    // ── v2.6: alerts to a channel
    { auto chan_key = [](const char* name, uint8_t key[32]) {        // as the app derives a hashtag channel
          uint8_t h[32]; SHA256 sha; sha.reset(); sha.update(name, strlen(name)); sha.finalize(h, 32);
          memset(key, 0, 32); memcpy(key, h, 16); };
      auto read_alert = [&](const uint8_t* buf, int len, const uint8_t key[32], std::string& text) -> bool {
          Pkt p; if (!parse(buf, len, p) || p.ptype != PT_GRP_TXT) return false;
          uint8_t h[32]; SHA256 sha; sha.reset(); sha.update(key, 16); sha.finalize(h, 32);
          if (p.payload[0] != h[0]) return false;
          uint8_t d[200]; int n = c_dec(key, d, p.payload + 1, p.payload_len - 1);
          if (n < 6 || d[4] != 0) return false;
          d[n] = 0; text = (char*)d + 5; return true; };
      auto find_alert = [&](const uint8_t key[32], std::string& text) -> bool {
          for (int i = 0; i < TXQ_SIZE; i++) if (txq[i].used && read_alert(txq[i].buf, txq[i].len, key, text)) return true;
          return false; };
      uint8_t key[32]; chan_key("#cascadia-ops", key);
      std::string txt;
      clearq();
      CHECK(cli("get alert.channel") == "> off" && cli("get alerts") == "> on (no alert.channel set)", "defaults: alerts on, no channel");
      CHECK(cli("alert test") == "Error: no alert.channel set" && queued() == 0, "no channel: nothing sent");
      CHECK(cli("set alert.channel #cascadia-ops") == "OK" && cli("get alert.channel") == "> #cascadia-ops", "set alert.channel #name");
      CHECK(cli("alert test") == "OK - alert sent" && find_alert(key, txt) && txt == "Hilltop: test alert",
            "test alert decrypts with the app's #channel key, 'name: text'");
      clearq();
      CHECK(cli("set alerts off") == "OK" && cli("alert test") == "Error: alerts are off" && queued() == 0, "alerts off: nothing sent");
      cli("set alerts on");
      CHECK(cli("set alert.channel nope") != "OK" && cli("get alert.channel") == "> off", "bad channel rejected (and cleared)");
      CHECK(cli("set alert.channel public") == "OK" && cli("get alert.channel") == "> Public", "public channel");
      { uint8_t pk[32] = { 0x8b,0x33,0x87,0xe9,0xc5,0xcd,0xea,0x6a,0xc9,0xe5,0xed,0xba,0xa1,0x15,0xcd,0x72 };
        clearq(); cli("alert test"); CHECK(find_alert(pk, txt), "public channel uses the standard Public key"); }
      CHECK(cli("set alert.channel 00112233445566778899aabbccddeeff") == "OK" && cli("get alert.channel") == "> private 00112233...", "private channel by hex key");
      cli("set alert.channel #cascadia-ops"); clearq();
      // battery warning: auto threshold = cutoff + 150
      cli("set battery.pin pb0"); cli("set battery.divider 2.00"); cli("set battery.cutoff 3300");
      CHECK(cli("get alert.battery") == "> auto (3450)", "alert.battery auto = cutoff + 150 mV");
      set_pin_mv(8, 1700, 3300);                                  // 3.40 V
      fake_ms += 400000; next_batt_s = 0; battery_monitor(uptime_s());
      CHECK(find_alert(key, txt) && txt.find("Hilltop: battery low: 3") == 0, "low-battery warning");
      clearq(); next_batt_s = 0; fake_ms += 400000; battery_monitor(uptime_s());
      CHECK(queued() == 0, "warned once (until it recovers)");
      // cutoff: alert goes out before standby
      set_pin_mv(8, 1600, 3300);
      int tx0 = radio.tx_count; bool slept = false;
      try { for (int i = 0; i < 4; i++) { fake_ms += 31000; battery_monitor(uptime_s()); } } catch (StandbyEntered&) { slept = true; }
      std::string last;
      CHECK(slept && radio.tx_count > tx0 && read_alert(radio.last_tx, radio.last_tx_len, key, last)
            && last.find("shutting down until 3500 mV") != std::string::npos, "cutoff alert transmitted before standby");
      fake_bkp = 0; cli("set battery.cutoff off"); set_pin_mv(8, 1950, 3300);
      // boot alert a minute after an unplanned restart
      fake_csr = (1UL << 29); xl_boot_alert_done = false; setup(); clearq();   // RAM starts fresh on a real reset
      fake_ms += 61000; loop();
      CHECK(find_alert(key, txt) && txt.find("restarted (watchdog") != std::string::npos, "boot alert after a watchdog reset");
      clearq(); cli("reboot"); fake_csr = (1UL << 28); xl_boot_alert_done = false; setup(); fake_ms += 61000; loop();
      CHECK(!find_alert(key, txt), "no boot alert after a reboot command");
      cli("set alert.channel off"); xl_init(); login(a, "swordfish", ts_now++, false); clearq(); }

    // ── v2.6: flood.ratelimit
    { CHECK(cli("get flood.ratelimit") == "> off", "flood.ratelimit off by default");
      CHECK(cli("set flood.ratelimit 2") == "OK", "set flood.ratelimit 2");
      auto grp = [&](uint8_t first_hop, uint8_t seq) {
          uint8_t pk[40]; int n = 0; pk[n++] = (PT_GRP_TXT << 2) | ROUTE_FLOOD; pk[n++] = 1; pk[n++] = first_hop;
          pk[n++] = 0x33; for (int i = 0; i < 18; i++) pk[n++] = (uint8_t)(seq * 7 + i);
          clearq(); on_receive(pk, n, 0); return queued(); };
      int a1 = grp(0x41, 1), a2 = grp(0x41, 2), a3 = grp(0x41, 3);
      CHECK(a1 == 1 && a2 == 1 && a3 == 0, "third channel flood from the same entry point in a minute is dropped");
      CHECK(grp(0x42, 4) == 1, "another entry point is not affected");
      fake_ms += 31000;
      CHECK(grp(0x41, 5) == 1 && grp(0x41, 6) == 0, "refills at 2 per minute");
      CHECK(cli("get flood.ratelimit") == "> 2 (dropped 2)", "dropped count shown");
      uint8_t ack[] = { (PT_ACK << 2) | ROUTE_FLOOD, 0, 1, 2, 3, 4 };
      int ok = 0; for (int i = 0; i < 5; i++) { ack[2] = i; clearq(); on_receive(ack, sizeof(ack), 0); ok += queued(); }
      CHECK(ok == 5, "ACKs are never rate limited");
      cli("set flood.ratelimit off"); clearq(); }

    // ── 1.18.0.1: repeat.battery / flood.battery
    { uint8_t seq = 0;
      auto flood = [&]() { uint8_t pk[40]; int n = 0; pk[n++] = (PT_GRP_TXT << 2) | ROUTE_FLOOD; pk[n++] = 1; pk[n++] = 0x45;
          pk[n++] = 0x34; seq++; for (int i = 0; i < 18; i++) pk[n++] = (uint8_t)(seq * 11 + i);
          clearq(); on_receive(pk, n, 0); return queued(); };
      auto direct = [&]() { seq++; uint8_t pk[] = { (PT_ACK<<2)|ROUTE_DIRECT, 0x02, own_pubkey[0], 0x66, seq, 0x5A, 0x5B, 0x5C };
          clearq(); on_receive(pk, sizeof(pk), 0); return queued() > 0 ? 1 : 0; };
      auto batt = [&](uint32_t mv) { set_pin_mv(8, mv / 2, 3300); fake_ms += 31000; loop(); };
      CHECK(cli("get repeat.battery") == "> off below=10%" && cli("get flood.battery") == "> off below=20%"
            && cli("get battery.empty") == "> 3000" && cli("get battery.full") == "> 4200", "battery forwarding defaults: off, 10% / 20%, 3000-4200 mV");
      cli("set battery.pin off");
      CHECK(cli("set flood.battery 40") == "OK - saved" && cli("get flood.battery") == "> on below=40%", "set flood.battery <pct> turns it on");
      CHECK(cli("get battery.forward").find("> battery=unknown mv=") == 0 && flood() == 1,
            "no battery.pin: no battery reading, nothing paused");
      cli("set battery.pin pb0"); cli("set battery.divider 2.00");
      batt(3400);                                                     // 33 %
      CHECK(cli("get battery.forward").find("> battery=33% mv=3") == 0
            && cli("get battery.forward").find("repeat=allowed flood=blocked") != std::string::npos, "battery.forward status");
      CHECK(flood() == 0 && direct() == 1, "below flood.battery: floods paused, direct still relayed");
      CHECK(cli("set repeat.battery 35") == "OK - saved" && direct() == 0, "below repeat.battery: direct paused too (applies at once)");
      { Client s; mk_client(s, 23); uint32_t ts = ts_now++; uint8_t data[16]; memcpy(data, &ts, 4); data[4] = ANON_REQ_TYPE_BASIC; data[5] = 0;
        uint8_t pl[120]; pl[0] = own_pubkey[0]; memcpy(pl + 1, s.pub, 32); int pn = 33 + c_enc(s.ss, pl + 33, data, 6);
        uint8_t pk[200]; int n = mk_pkt(pk, (PT_ANON_REQ << 2) | ROUTE_DIRECT, NULL, 0, pl, pn);
        xl_lg_n = 0; xl_lock_until = 0; clearq(); on_receive(pk, n, 20);
        CHECK(queued() == 1, "own replies still go out while paused"); }
      batt(3420);                                                     // 35 %: not yet 2 points above
      CHECK(direct() == 0, "no resume until 2 points above the threshold");
      batt(3450);                                                     // 37 %
      CHECK(direct() == 1 && flood() == 0, "37%: repeat resumes, floods stay paused until 42%");
      batt(3510);                                                     // 42 %
      CHECK(flood() == 1, "42%: floods resume");
      CHECK(cli("set battery.full 3050") == "Error: battery.full must exceed battery.empty by at least 100 mV"
            && cli("set battery.empty 1999") == "Error: use set battery.empty 2000-20000 (mV)"
            && cli("set flood.battery 0") == "Error: use set flood.battery off|on|1-100", "range checks");
      CHECK(cli("set battery.full 3500") == "OK - saved" && cli("get battery.forward").find("battery=100%") != std::string::npos,
            "battery.full changes the percentage");
      cli("set repeat.battery off"); cli("set flood.battery off");
      setup();
      CHECK(cli("get flood.battery") == "> off below=40%" && cli("get repeat.battery") == "> off below=35%" && cli("get battery.full") == "> 3500",
            "settings survive reboot; off keeps the threshold for the next 'on'");
      cli("set battery.full 4200"); cli("set battery.pin off");
      xl_init(); login(a, "swordfish", ts_now++, false); clearq(); }


    // ── 1.17.1.2: CAD before transmitting
    { CHECK(cli("get cad") == "> off (busy 0)" && cli("set cad on") == "OK", "cad on");
      clearq(); cli("advert.zerohop");
      radio.scan_result = RADIOLIB_LORA_DETECTED;
      int tx0 = radio.tx_count, sc0 = radio.scans;
      fake_ms += 2000; txq_service(0);
      CHECK(radio.scans == sc0 + 1 && radio.tx_count == tx0 && queued() == 1, "LoRa detected by CAD: transmission held back");
      radio.scan_result = RADIOLIB_CHANNEL_FREE;
      fake_ms += 2000; txq_service(0);
      CHECK(radio.tx_count == tx0 + 1 && queued() == 0, "channel free: sent");
      CHECK(cli("get cad") == "> on (busy 1)", "cad busy count");
      cli("set cad off"); clearq(); }

    // ── 1.17.1.2: rxdelay — the strongest copy of a flood is the one forwarded
    { CHECK(cli("get rxdelay").find("> 0") == 0 && cli("set rxdelay 10") == "OK", "rxdelay 10");
      uint8_t pl[30]; for (int i = 0; i < 30; i++) pl[i] = (uint8_t)(0x90 + i);
      uint8_t weak[40], strong[40]; int n = 0;
      weak[n++] = (PT_GRP_TXT << 2) | ROUTE_FLOOD; weak[n++] = 2; weak[n++] = 0x51; weak[n++] = 0x52; memcpy(weak + n, pl, 30); n += 30;
      int m = 0; strong[m++] = (PT_GRP_TXT << 2) | ROUTE_FLOOD; strong[m++] = 1; strong[m++] = 0x61; memcpy(strong + m, pl, 30); m += 30;
      clearq(); on_receive(weak, n, -28);                          // barely decodable: long wait
      TxItem* t = last_q();
      uint32_t due_weak = t ? t->due - fake_ms : 0;
      CHECK(t && due_weak > 300, "weak copy waits (rx delay)");
      on_receive(strong, m, 40);                                   // strong copy over another path
      t = last_q();
      CHECK(queued() == 1 && t->buf[1] == 2 && t->buf[2] == 0x61 && t->buf[3] == own_pubkey[0] && t->due - fake_ms < due_weak,
            "stronger copy replaces the queued weak one, sooner, with its own path");
      on_receive(weak, n, -28);
      CHECK(last_q()->buf[2] == 0x61, "a weaker repeat doesn't replace it back");
      CHECK(cli("get rxdelay") == "> 10 (better copies 1)", "better-copy count");
      cli("set rxdelay 0"); clearq();
      on_receive(strong, m, 40);
      CHECK(queued() == 0, "rxdelay off: duplicates dropped as before"); clearq(); }

    // ── 1.17.1.2: radio watchdog
    { CHECK(cli("get radio.watchdog").find("> 6 h") == 0, "radio.watchdog default 6 h");
      uint32_t f0 = stat_radio_wd;
      last_rx_ms = fake_ms; fake_ms += 5UL * 3600000UL; loop();
      CHECK(stat_radio_wd == f0, "5 h of silence: nothing yet");
      fake_ms += 3600000UL + 1000; loop();
      CHECK(stat_radio_wd == f0 + 1, "6 h of silence: radio re-initialised");
      CHECK(cli("set radio.watchdog off") == "OK" && cli("get radio.watchdog") == "> off", "radio.watchdog off");
      fake_ms += 7UL * 3600000UL; loop();
      CHECK(stat_radio_wd == f0 + 1, "off: never fires");
      cli("set radio.watchdog 6"); last_rx_ms = fake_ms; clearq(); }

    // ── issue #1: DIO1 on PC15, radio.irq (test build, RAM only)
    { int8_t was = dio1_ok;
      dio1_ok = 0;
      CHECK(cli("set radio.irq dio1").find("Error: DIO1 isn't wired") == 0, "radio.irq: refused when the self-test failed");
      CHECK(cli("set radio.irq stop").find("OK - radio.irq stop") == 0, "radio.irq stop works without DIO1");
      console_until = fake_ms; reboot_pending = false; clearq(); activity_at = 0; header_seen = false;
      for (int i = 0; i < RT_SLOTS; i++) rt[i].used = false;
      CHECK(idle_ok(), "stop without DIO1: idles");
      { int r0 = radio.irq_reads; loop(); CHECK(radio.irq_reads > r0, "stop without DIO1: polls the radio on every wake"); }
      cli("set radio.irq off");
      CHECK(cli("get radio.irq").find("> off (DIO1 not wired") == 0, "radio.irq: off on an unwired board");
      dio1_ok = 1;
      CHECK(cli("set radio.irq banana") == "Error: off, dio1 or stop", "radio.irq: bad value");
      CHECK(cli("set radio.irq dio1").find("OK - radio.irq dio1") == 0, "radio.irq dio1 accepted");
      clearq(); for (int i = 0; i < RT_SLOTS; i++) rt[i].used = false;
      activity_at = 0; header_seen = false; fake_dio1_level = false;
      int r0 = radio.irq_reads; loop();
      CHECK(radio.irq_reads == r0, "dio1: DIO1 low, no SPI poll");
      fake_dio1_level = true; r0 = radio.irq_reads; loop();
      CHECK(radio.irq_reads > r0, "dio1: DIO1 high, flags read");
      fake_dio1_level = false;
      radio.irq = RADIOLIB_SX126X_IRQ_PREAMBLE_DETECTED; fake_dio1_level = true; loop();
      CHECK(activity_at != 0, "dio1: a stray preamble starts the usual time limit");
      fake_ms += 2000; loop();
      CHECK(activity_at == 0, "dio1: and is let go when it expires");
      radio.irq = 0; fake_dio1_level = false;
      activity_at = fake_ms; r0 = radio.irq_reads; loop();
      CHECK(radio.irq_reads > r0, "dio1: polls while a packet may be arriving");
      activity_at = 0; header_seen = false;
      CHECK(cli("set radio.irq stop").find("OK - radio.irq stop") == 0 && rtc_ok, "radio.irq stop accepted");
      CHECK(cli("get radio.irq").find("> stop (DIO1 wired)") == 0 && cal.irq == 2, "get radio.irq shows the mode; it is saved");
      { console_until = fake_ms + 30000; for (int i = 0; i < 10; i++) { idle_stop(); fake_ms += 1000; } idle_stop();
        CHECK(cli("get radio.irq").find(" console=") != std::string::npos && st_console_ms >= 9000, "get radio.irq shows time kept awake by the console"); }
      console_until = fake_ms; reboot_pending = false;   // a reboot earlier in the tests never happened
      CHECK(idle_ok(), "stop: idle with nothing queued");
      console_until = fake_ms + 5000; CHECK(!idle_ok(), "stop: console activity keeps it awake");
      console_until = fake_ms; log_on = true; CHECK(!idle_ok(), "stop: logging keeps it awake"); log_on = false;
      CHECK(cli("set radio.irq off") == "OK - radio.irq off", "radio.irq off");
      r0 = radio.irq_reads; loop();
      CHECK(radio.irq_reads > r0, "off: polls every loop again");
      dio1_ok = was; clearq(); }

    // ── radio.rxps: SX1262 RX duty cycling (test build)
    { int8_t was = dio1_ok;
      dio1_ok = 0;
      CHECK(cli("set radio.rxps on").find("Error: needs DIO1") == 0, "rxps: refused without DIO1");
      dio1_ok = 1; irq_mode = 0;
      CHECK(cli("set radio.rxps 64").find("Error: off, on, 16 or 32") == 0, "rxps: bad value");
      int d0 = radio.rx_duty;
      std::string r = cli("set radio.rxps on");
      CHECK(r.find("OK - radio.rxps on") == 0 || r.find("OK - but continuous") == 0, "rxps on accepted");
      CHECK(irq_mode == 1, "rxps: turns on the dio1 gate");
      if (cfg.sf <= 8) {
        CHECK(radio.rx_duty > d0 && radio.duty_pre == 32 && rxps_armed, "rxps: duty cycle armed for 32-symbol senders");
        CHECK(cli("get radio.rxps").find("> on: pre=32 rx=") == 0, "get radio.rxps shows the windows");
        CHECK(rxps_rx_us > 0 && rxps_sleep_us > rxps_rx_us, "rxps: sleeps longer than it listens at SF<=8");
        int c0 = radio.rx_cont; noise_floor_sample(0); CHECK(radio.rx_cont == c0, "rxps: no RSSI sampling");
        // a stray preamble that expires re-arms the duty cycle
        d0 = radio.rx_duty; activity_at = 0;
        rx_active(RADIOLIB_SX126X_IRQ_PREAMBLE_DETECTED); fake_ms += preamble_ms + 1;
        rx_active(RADIOLIB_SX126X_IRQ_PREAMBLE_DETECTED);
        CHECK(radio.rx_duty > d0 && rxps_rearms > 0, "rxps: re-armed after the activity timeout");
        CHECK(cli("set radio.rxps 16").find("OK - but continuous") == 0 && !rxps_armed, "rxps 16 at SF<=8: no room to sleep");
      }
      cli("set radio.rxps on");
      CHECK(cli("set radio.irq off").find("OK") == 0 && rxps_pre == 0, "radio.irq off also ends rxps");
      CHECK(cli("get radio.rxps") == "> off", "rxps off");
      d0 = radio.rx_duty; int c1 = radio.rx_cont; rx_start();
      CHECK(radio.rx_duty == d0 && radio.rx_cont > c1, "rxps off: continuous RX");
      dio1_ok = was; irq_mode = 0; }

    // ── radio2 with power saving: hop-aware stop
    { int8_t was = dio1_ok; dio1_ok = 1; clearq();
      CHECK(cli("set radio2 mediamesh").find("OK - radio2") == 0, "r2+ps: radio2 on");
      CHECK(r2_active(), "r2+ps: relaying");
      cli("set radio.irq dio1");
      CHECK(cli("set radio.rxps on").find("OK - radio.rxps on: waits while radio2 is on") == 0 && !rxps_armed, "rxps: set ahead, waits for radio2");
      CHECK(cal.rxps == 1 && cal.irq == 1, "rxps and radio.irq are saved");
      CHECK(cli("set radio2 off").find("OK") == 0, "radio2 off");
      fake_ms += 3000; loop(); clearq();
      CHECK(rxps_armed || cfg.sf > 8, "radio2 off: rxps takes over");
      CHECK(cli("set radio2 mediamesh").find("OK - radio2") == 0, "radio2 back on");
      fake_ms += 3000; loop(); clearq();
      CHECK(!rxps_armed, "radio2 on: continuous RX again");
      cli("set radio.rxps off");
      CHECK(cal.rxps == 0, "rxps off is saved");
      // hop-aware stop: radio2 no longer blocks STOP when DIO1 is wired
      cli("set radio.irq stop"); console_until = fake_ms; reboot_pending = false; clearq();
      for (int i = 0; i < RT_SLOTS; i++) rt[i].used = false;
      activity_at = 0; header_seen = false; r2_apply_at = 0;
      CHECK(idle_ok(), "stop: idles between radio2 hops with DIO1");
      fake_dio1_level = false; { int r0 = radio.irq_reads; loop(); CHECK(radio.irq_reads == r0, "radio2 + gate: no SPI poll while DIO1 is low"); }
      dio1_ok = 0; CHECK(!idle_ok(), "stop: radio2 without DIO1 stays awake"); dio1_ok = 1;
      // test5: a queued send no longer keeps it awake; STOP wakes 1 ms before it's due
      { uint8_t pk[20] = { 0x11, 0 }; clearq();
        CHECK(next_due_ms() == INT32_MAX, "test5: nothing queued");
        int q = txq_push1(pk, sizeof pk, 1, 700, cur_prof);
        CHECK(q >= 0 && idle_ok(), "test5: idles with a send waiting");
        int32_t d = next_due_ms(); CHECK(d > 600 && d <= 700, "test5: next_due_ms finds the waiting send");
        if (q >= 0) txq[q].prof = !cur_prof;
        CHECK(next_due_ms() == INT32_MAX, "test5: a send for the other profile waits for the hop");
        clearq(); }
      // test6: sleep through a packet once its header is in
      { clearq(); activity_at = 0; header_seen = false; hdr_latched = false;
        console_until = fake_ms; uint32_t s0 = st_rx_sleeps;
        radio.irq = RADIOLIB_SX126X_IRQ_HEADER_VALID; fake_dio1_level = true; loop();
        CHECK(hdr_latched && header_seen && st_rx_sleeps == s0 + 1, "test6: header latched, flags cleared");
        fake_dio1_level = false; radio.irq = 0;
        CHECK(rx_active(0), "test6: the packet still counts as arriving");
        console_until = fake_ms;
        CHECK(idle_ok(), "test6: STOP allowed while the packet arrives");
        { int r0 = radio.irq_reads; uint32_t sw0 = sw_count; loop();
          CHECK(radio.irq_reads == r0 && sw_count == sw0, "test6: no SPI poll and no hop while latched"); }
        fake_ms += max_pkt_ms + 1;
        CHECK(!rx_active(0) && !hdr_latched && !header_seen, "test6: backstop lets go after max_pkt_ms");
        radio.irq = RADIOLIB_SX126X_IRQ_HEADER_VALID; fake_dio1_level = true; loop(); fake_dio1_level = false; radio.irq = 0;
        CHECK(hdr_latched, "test6: latched again");
        rx_start(); CHECK(!hdr_latched, "test6: a fresh receive clears the latch");
        activity_at = 0; header_seen = false; }
      // 1.19.0.2.3: switch time follows the 95th percentile of the last 64 hops, not the single slowest
      { sw_test[0] = sw_test[1] = 4; sw_hist_n = 0; sw_max_ok_us = 3500;
        for (int i = 0; i < 64; i++) sw_sample(i == 10 ? 9000 : 2000 + (i % 8) * 10);   // one 9 ms outlier
        CHECK(sw_max_ok_us >= 2000 && sw_max_ok_us < 2100, "percentile: one slow hop doesn't size the preambles");
        for (int i = 0; i < 64; i++) sw_sample(i % 16 == 0 ? 3000 : 2000);              // 4 slow hops in 64
        CHECK(sw_max_ok_us == 3000, "percentile: a slow hop every 16 does");
        uint16_t pre1 = pre_eff[1];
        CHECK(pre1 >= 32, "percentile: preambles re-sized");
        CHECK(cli("stats-core").find("\"radio_irq\":") != std::string::npos && cli("stats-core").find("\"stop_pct\":") != std::string::npos,
              "stats-core reports power saving"); }
      { uint32_t m0 = sw_max_ok_us, n0 = sw_count; sw_quiet = true; radio_tune(!cur_prof); sw_quiet = false;
        CHECK(sw_max_ok_us == m0 && sw_count == n0 + 1, "test5: hops straight out of STOP aren't timed"); }
      cli("set radio.irq off"); cli("set radio2 off");
      CHECK(cal.irq == 0 && cal.rxps == 0, "radio.irq off is saved, and ends rxps");
      dio1_ok = was; irq_mode = 0; clearq(); }

    // ── 1.17.1.2: login attempt limits
    { limiter_on = true; xl_lg_n = 0; xl_lock_until = 0; xl_bad = 0; xl_lock_level = 0;
      Client z; mk_client(z, 77);
      login(z, "x1", ts_now++, false); login(z, "x2", ts_now++, false);
      CHECK(xl_lock_until == 0, "two wrong passwords: no lockout yet");
      login(z, "x3", ts_now++, false);
      CHECK(xl_lock_until != 0, "third wrong password in a row: locked out");
      login(a, "swordfish", ts_now++, false);
      CHECK(queued() == 0, "locked out: even the right password is ignored for a minute");
      fake_ms += 61000;
      login(a, "swordfish", ts_now++, false);
      CHECK(queued() == 1, "after the lockout, the right password works");
      fake_ms += 61000; xl_lg_n = 0;
      for (int i = 0; i < 5; i++) login(a, "swordfish", ts_now++, false);
      login(a, "swordfish", ts_now++, false);
      CHECK(queued() == 0, "more than 5 attempts a minute: ignored");
      limiter_on = false; fake_ms += 61000; login(a, "swordfish", ts_now++, false); clearq(); }

    // ── 1.17.1.2: neighbour RSSI and times heard
    { memset(xl_nb, 0, sizeof(xl_nb));
      while (uptime_s() & 1) fake_ms += 1000;                     // heard_up is stored as uptime | 1
      uint8_t k1[32]; memset(k1, 0x2A, 32);
      last_rssi = -97; xl_note_neighbour(k1, 12); fake_ms += 5000; last_rssi = -95; xl_note_neighbour(k1, 14); fake_ms += 5000;
      CHECK(cli("neighbors.detail") == "p1/1\n2A2A2A2A:5:14:-95:2", "neighbors.detail: key:secs:snr:rssi:times heard");
      CHECK(cli("neighbors") == "2A2A2A2A:5:14", "neighbors keeps the upstream format"); clearq(); }


    // ── 1.17.1.2: tempradio
    { std::string before = cli("get radio");
      reboot_pending = false;                                     // left set by the stubbed reboot earlier
      CHECK(rcli(a, "tempradio 915.000,250,10,5,30", 1) == "OK - temp params for 30 mins", "tempradio accepted");
      CHECK(cfg.freq_khz == 910525, "not applied until the reply has gone out");
      fake_ms += 2100; loop();
      CHECK(cfg.freq_khz == 915000 && cfg.sf == 10 && cli("get radio") == "> 910.525,62.5,7,5 (temp: 915,250,10,5)", "applied after 2 s");
      cli("set name Hilltop");                                    // a save while temp is live
      CHECK(((Config*)CONFIG_ADDR)->freq_khz == 910525, "saves keep the real radio params");
      fake_ms += 30UL * 60000UL; loop();
      CHECK(cfg.freq_khz == 910525 && cfg.sf == 7 && cli("get radio") == "> 910.525,62.5,7,5", "reverts after the timeout");
      CHECK(cli("tempradio 915,250,10,5,0") == "Error, invalid params", "minutes required");
      clearq(); }


    // ── LoRa OTA relay (mikecarper protocol), only during tempradio
    { auto ota = [&](uint8_t msg, uint8_t hops, uint8_t seq) {
          uint8_t pk[64]; int n = 0; pk[n++] = (PT_OTA << 2) | ROUTE_FLOOD; pk[n++] = hops;
          for (int i = 0; i < hops; i++) pk[n++] = 0x30 + i;
          pk[n++] = msg; for (int i = 0; i < 20; i++) pk[n++] = (uint8_t)(seq + i);
          on_receive(pk, n, 10); };
      clearq(); ota(0x07, 1, 1);
      CHECK(queued() == 0, "OTA packets ignored outside tempradio");
      reboot_pending = false;
      cli("tempradio 910.525,250,7,5,60"); fake_ms += 2100; loop(); clearq();
      CHECK(tr_active, "tempradio running");
      ota(0x07, 1, 2);                                                // OTA_DATA (active transfer)
      TxItem* t = last_q();
      CHECK(queued() == 1 && t->pri == 0 && t->buf[1] == 2 && t->buf[3] == own_pubkey[0], "OTA DATA relayed at primary priority, hash appended");
      ota(0x07, 1, 2);
      CHECK(queued() == 1, "identical copy still queued: not added twice");
      clearq(); ota(0x07, 1, 2);
      CHECK(queued() == 0, "same packet again right away: duplicate");
      ota(0x07, 3, 2);
      CHECK(queued() == 0, "longer-path copy: downstream echo");
      fake_ms += 1100; ota(0x07, 1, 2);
      CHECK(queued() == 1, "re-sent after the quiet time: forwarded again (retry after a loss)");
      clearq(); ota(0x01, 0, 9);                                      // OTA_ADV (discovery)
      CHECK(queued() == 1 && last_q()->pri == 250, "discovery relayed at background priority");
      int fm = cfg.flood_max; cfg.flood_max = 8;
      clearq(); ota(0x07, 8, 3);
      CHECK(queued() == 0, "flood.max still applies"); cfg.flood_max = fm;
      CHECK(cli("normalradio") == "OK - restoring normal radio", "normalradio");
      fake_ms += 2100; loop();
      CHECK(!tr_active && cfg.freq_khz == 910525 && cfg.bw_hz == 62500, "normalradio restores the saved radio");
      clearq(); ota(0x07, 1, 4);
      CHECK(queued() == 0, "and OTA relay stops"); clearq(); }

    // ── advert layout + routed-direct signature (Halo Keymind Cascade 1.18.0.3) ──
    { uint8_t sk[32], pkey[32]; for (int i = 0; i < 32; i++) sk[i] = i*5+1; Ed25519::derivePublicKey(pkey, sk);
      // route: ROUTE_FLOOD or ROUTE_DIRECT; app/app_len: signed app data; tail: unsigned bytes appended
      auto mk = [&](uint8_t* out, uint8_t route, uint8_t hops, const uint8_t* path, uint32_t ts,
                    const uint8_t* app, int app_len, int tail, bool forge) {
          int n = 0; out[n++] = (PT_ADVERT<<2)|route; out[n++] = hops;
          for (int i = 0; i < hops; i++) out[n++] = path ? path[i] : 0x50+i;
          uint8_t* pl = out+n; memcpy(pl, pkey, 32); memcpy(pl+32, &ts, 4); memcpy(pl+100, app, app_len);
          uint8_t m[80]; memcpy(m, pl, 36); memcpy(m+36, app, app_len);
          Ed25519::sign(pl+36, sk, pkey, m, 36+app_len); if (forge) pl[40] ^= 1;
          for (int i = 0; i < tail; i++) pl[100+app_len+i] = 0xA0+i;
          return n+100+app_len+tail; };
      uint8_t buf[260]; uint32_t base = clock_now() + 200000;
      uint8_t name[] = {0x82,'R','p','t'};
      uint8_t full[32]; full[0] = 0x82; for (int i = 1; i < 32; i++) full[i] = 'a'+i%26;
      int n = mk(buf, ROUTE_FLOOD, 1, NULL, base, full, 32, 0, false); on_receive(buf, n, 0);
      CHECK(queued() == 1, "advert with 32 bytes of signed app data forwarded"); clearq();
      n = mk(buf, ROUTE_FLOOD, 1, NULL, base+1, full, 32, 3, false); on_receive(buf, n, 0);
      CHECK(queued() == 0, "advert with an unsigned tail past 32 bytes dropped (oversized)"); clearq();
      n = mk(buf, ROUTE_FLOOD, 1, NULL, base+2, NULL, 0, 0, false); on_receive(buf, n, 0);
      CHECK(queued() == 1, "advert with no app data still forwarded"); clearq();
      uint8_t latlon_short[] = {0x92,1,2,3,4,5,6};                 // lat/lon flag, 6 of 8 bytes
      n = mk(buf, ROUTE_FLOOD, 1, NULL, base+3, latlon_short, 7, 0, false); on_receive(buf, n, 0);
      CHECK(queued() == 0, "advert with truncated lat/lon dropped"); clearq();
      uint8_t latlon_ok[] = {0x92,1,2,3,4,5,6,7,8};
      n = mk(buf, ROUTE_FLOOD, 1, NULL, base+4, latlon_ok, 9, 0, false); on_receive(buf, n, 0);
      CHECK(queued() == 1, "advert with complete lat/lon (no name) forwarded"); clearq();
      uint8_t feat_short[] = {0x62,1,2,3};                         // feat1+feat2 need 4 bytes
      n = mk(buf, ROUTE_FLOOD, 1, NULL, base+5, feat_short, 4, 0, false); on_receive(buf, n, 0);
      CHECK(queued() == 0, "advert with truncated feat1/feat2 dropped"); clearq();
      uint8_t path[2] = { own_pubkey[0], 0x77 };
      n = mk(buf, ROUTE_DIRECT, 2, path, base+6, name, 4, 0, true); on_receive(buf, n, 0);
      CHECK(queued() == 0, "routed-direct forged advert not relayed"); clearq();
      n = mk(buf, ROUTE_DIRECT, 2, path, base+7, name, 4, 0, false); on_receive(buf, n, 0);
      TxItem* t = last_q();
      CHECK(queued() == 1 && t && t->buf[1] == 1 && t->buf[2] == 0x77, "routed-direct valid advert relayed to the next hop"); clearq();
      on_receive(buf, n, 0);
      CHECK(queued() == 0, "routed-direct advert duplicate dropped"); clearq();
      n = mk(buf, ROUTE_DIRECT, 2, path, base+8, full, 32, 2, false); on_receive(buf, n, 0);
      CHECK(queued() == 0, "routed-direct oversized advert not relayed"); clearq(); }

    // ── 1.18.0.3: radio2 (second profile, time-shared)
    { clearq(); fake_ms += 121000;
      CHECK(radio.pre == 32 && pre_eff[0] == 32, "SF7 primary sends a 32-symbol preamble, as upstream 1.18");
      CHECK(cli("get radio2") == "> off" && cli("get radio2.cross") == "> off" && cli("get tx.reply") == "> both"
            && cli("get radio2.status") == "> off", "radio2 defaults: off, cross off, tx.reply both");
      CHECK(cli("set radio2 911,300,7,5,rxtx") == "Error, invalid radio2 params", "radio2: bandwidth must be a LoRa one");
      CHECK(cli("set radio2 911,250,7,5,both") == "Error, invalid radio2 params", "radio2: mode rx or rxtx");
      CHECK(cli("set radio2.cross maybe").find("Error") == 0 && cli("set tx.reply radio force").find("Error") == 0, "cross / tx.reply checks");
      // regional MediaMesh presets from the saved primary frequency (Halo Keymind Cascade 1.18.0.3)
      { uint32_t f0 = cfg.freq_khz;
        cfg.freq_khz = 869618;
                CHECK(cli("set radio2 mediamesh").find("OK - radio2 869.525,125,5,7,rxtx; timing self-test pending") == 0, "EU868 primary: mediamesh = 869.525 / 125 kHz / SF5 / CR7");
        CHECK(cli("set radio2 mediamesh-range").find("OK - radio2 869.525,62.5,5,7,rxtx; timing self-test pending") == 0, "EU868 primary: mediamesh-range = 62.5 kHz");
        cfg.freq_khz = 915800;
        CHECK(cli("set radio2 mediamesh").find("OK - radio2 922.5,250,7,5,rxtx") == 0, "AU/NZ primary: mediamesh = 922.500");
        cfg.freq_khz = 433650;
        CHECK(cli("set radio2 mediamesh-range").find("OK - radio2 434.25,125,7,5,rxtx") == 0, "EU433 primary: mediamesh-range = 434.250 / 125 kHz");
        cfg.freq_khz = 915000;
        CHECK(cli("set radio2 mediamesh") == "Error: no regional MediaMesh preset; use tuple", "custom primary: no preset");
        cfg.freq_khz = 927875;
        CHECK(cli("set radio2 mediamesh").find("OK - radio2 911.15,250,7,5,rxtx") == 0, "US (927.875) primary: the US channel");
        cfg.freq_khz = f0; }
      std::string r = cli("set radio2 mediamesh");
      CHECK(r == "OK - radio2 911.15,250,7,5,rxtx; timing self-test pending", "set radio2 mediamesh (911.150 / 250 kHz / SF7 / CR5, rxtx)");
      CHECK(radio.f_khz == 910525, "radio2 waits 2 s so the reply goes out first");
      fake_ms += 2100; loop();
      CHECK(r2_active() && cur_prof == 0 && radio.pre == 32 && pre_eff[1] == 48, "applied: radio keeps 32 symbols, radio2 gets 48 (auto)");
      CHECK(cli("get radio2.scan") == "> first=radio visits=9421,19347us pre=32,48",
            "scan: 4.6 symbols on the slower profile, the rest of half its preamble on the faster");
      int hops = 0; uint32_t seen_f[2] = {0, 0};
      for (int i = 0; i < 16; i++) { fake_ms += 10; loop(); if (radio.f_khz != seen_f[cur_prof]) { seen_f[cur_prof] = radio.f_khz; } hops = (int)sw_count; }
      CHECK(seen_f[0] == 910525 && seen_f[1] == 911150 && radio.bw_hz == (cur_prof ? 250000u : 62500u), "loop alternates between the two profiles");
      CHECK(r2_ready() && cli("get radio2.status").find("test=4/4,4/4 ready") != std::string::npos, "switch self-test: 4 hops each way");
      CHECK(cli("get radio2.timing").find("> chirps=4.6,37.78; need=32,48; switch=2000us;") == 0, "radio2.timing");
      CHECK(cli("get radio2.timing").find("; WARN recommended preamble: radio2=48") != std::string::npos,
            "timing warns that radio2 senders need more than 32 symbols");
      // a packet being received holds the profile
      while (cur_prof != 1) { fake_ms += 10; loop(); }
      uint32_t sc = sw_count; radio.irq = RADIOLIB_SX126X_IRQ_HEADER_VALID;
      fake_ms += 30; loop(); fake_ms += 30; loop();
      CHECK(sw_count == sc && cur_prof == 1, "header seen: stays on the profile until the packet is in");
      radio.irq = 0; fake_ms += 30; loop();
      CHECK(sw_count == sc + 1, "then scanning resumes");
      // forwarding follows the arrival profile
      uint8_t seq = 0;
      auto flood_on = [&](uint8_t prof) { uint8_t pk[40]; int n = 0; pk[n++] = (PT_GRP_TXT << 2) | ROUTE_FLOOD; pk[n++] = 1; pk[n++] = 0x47;
          pk[n++] = 0x35; seq++; for (int i = 0; i < 18; i++) pk[n++] = (uint8_t)(seq * 13 + i);
          clearq(); rx_prof = prof; on_receive(pk, n, 0); rx_prof = 0;
          int m = 0; for (int i = 0; i < TXQ_SIZE; i++) if (txq[i].used) m |= 1 << txq[i].prof; return m; };
      CHECK(flood_on(1) == 2 && flood_on(0) == 1, "cross off: a flood is relayed on the profile it arrived on");
      cli("set radio2.cross on");
      CHECK(flood_on(1) == 3 && flood_on(0) == 3, "cross on: relayed on both profiles");
      cli("set radio2.cross auto");
      CHECK(flood_on(1) == 3, "cross auto: both (neither profile is temporary)");
      cli("set radio2.cross off");
      // own adverts stay on radio unless crossing
      clearq(); cli("advert.zerohop");
      CHECK(queued() == 1 && last_q()->prof == 0, "own advert: radio only (cross off)");
      // a copy for radio2 waits until the radio is on radio2
      { clearq(); flood_on(1); fake_ms += 5000; int tx0 = radio.tx_count;
        cur_prof = 0; txq_service(0);
        CHECK(radio.tx_count == tx0 && queued() == 1, "radio2 copy not sent while on radio");
        cur_prof = 1; txq_service(0);
        CHECK(radio.tx_count == tx0 + 1 && queued() == 0 && r2_txn[1] >= 1, "sent once the radio is on radio2"); clearq(); }
      // replies: tx.reply
      auto login_on = [&](uint8_t prof) { rx_prof = prof; login(a, "swordfish", ts_now++, false); rx_prof = 0;
          int m = 0; for (int i = 0; i < TXQ_SIZE; i++) if (txq[i].used) m |= 1 << txq[i].prof; clearq(); return m; };
      auto cli_on = [&](uint8_t prof) { rx_prof = prof; rcli(a, "get name", 1); rx_prof = 0;
          int m = 0; for (int i = 0; i < TXQ_SIZE; i++) if (txq[i].used) m |= 1 << txq[i].prof; clearq(); return m; };
      // 1.18.0.4: tx.reply covers admin CLI replies only (Halo Keymind Cascade 1.18.0.2)
      CHECK(cli_on(1) == 3 && cli_on(0) == 3, "tx.reply both: an admin CLI reply goes out on both profiles");
      CHECK(login_on(1) == 2 && login_on(0) == 1, "login replies follow crossing (cross off: the arrival profile), not tx.reply");
      cli("set tx.reply radio");  CHECK(cli_on(1) == 1, "tx.reply radio: radio only");
      cli("set tx.reply radio2"); CHECK(cli_on(1) == 2, "tx.reply radio2: radio2 only");
      CHECK(cli_on(0) == 3, "1.19.0.1: tx.reply radio2, command on radio: answered on radio as well (adminReplyTxPolicy)");
      cli("set tx.reply auto");   CHECK(cli_on(1) == 2 && cli_on(0) == 1, "tx.reply auto: the profile the request came in on");
      cli("set tx.reply off");    CHECK(cli_on(1) == 0 && login_on(0) == 1, "tx.reply off: admin CLI replies suppressed, login replies not");
      CHECK(cli_on(0) == 1, "1.19.0.1: tx.reply off, command on radio: still answered on radio");
      cli("set tx.reply both");
      // rx-only radio2
      cli("set radio2 911.15,250,7,5,rx"); fake_ms += 2100; loop();
      CHECK(cli("get radio2") == "> 911.15,250,7,5,rx", "radio2 rx-only");
      CHECK(flood_on(1) == 0, "rx-only, cross off: nothing relayed from radio2");
      CHECK(cli_on(1) == 1 && cli("get tx.reply") == "> both (radio2 can't transmit)", "rx-only: admin CLI replies on radio only");
      CHECK(login_on(1) == 0, "rx-only, cross off: a login reply from radio2 has nowhere to go (as forwarding)");
      cli("set tx.reply auto");   CHECK(cli_on(1) == 1, "1.19.0.1: rx-only radio2, tx.reply auto: answered on radio");
      cli("set tx.reply radio2"); CHECK(cli_on(1) == 1, "1.19.0.1: rx-only radio2, tx.reply radio2: answered on radio");
      cli("set tx.reply off");    CHECK(cli_on(1) == 0, "rx-only radio2, tx.reply off: no reply");
      cli("set tx.reply both");
      // 1.19.0.1: a login on an rx-only radio2 that can't answer is left for the copy on radio
      { uint32_t ts = ts_now++; uint8_t data[32]; memcpy(data, &ts, 4); strcpy((char*)data + 4, "swordfish");
        uint8_t pl[120]; pl[0] = own_pubkey[0]; memcpy(pl + 1, a.pub, 32);
        int pn = 33 + c_enc(a.ss, pl + 33, data, 4 + 9);
        uint8_t pk[200]; int n = mk_pkt(pk, (PT_ANON_REQ << 2) | ROUTE_DIRECT, NULL, 0, pl, pn);
        xl_lg_n = 0; xl_lock_until = 0; uint32_t lg = stat_logins;
        clearq(); rx_prof = 1; on_receive(pk, n, 20); rx_prof = 0;
        CHECK(queued() == 0 && stat_logins == lg, "rx-only radio2 login: deferred (no reply, not counted)");
        clearq(); on_receive(pk, n, 20);
        CHECK(queued() == 1 && stat_logins == lg + 1, "the same login heard on radio is then answered (not a duplicate or replay)");
        clearq(); }
      cli("set tx.reply both force"); CHECK(cli_on(1) == 3 && cli("get tx.reply") == "> both force", "tx.reply both force: admin CLI replies on rx-only radio2 too");
      CHECK(login_on(1) == 0, "force does not apply to login replies");
      cli("set tx.reply both"); cli("set radio2.cross on");
      CHECK(flood_on(1) == 1, "rx-only + cross on: radio2 traffic relayed on radio");
      cli("set radio2.cross off");
      // discovery trailer
      cli("set radio2 mediamesh"); fake_ms += 2100; loop(); fake_ms += 121000;
      { uint8_t rq[12] = { (PT_CONTROL << 2) | ROUTE_DIRECT, 0, 0x82, 4, 0xAB, 0xCD, 0xEF, 0x01, 0, 0, 0, 0 };
        clearq(); on_receive(rq, 12, 20);
        TxItem* t = nullptr; for (int i = 0; i < TXQ_SIZE; i++) if (txq[i].used && txq[i].prof == 0) t = &txq[i];
        uint32_t f = 0, bw = 0; if (t && t->len >= 52) { memcpy(&f, t->buf + 2 + 40, 4); memcpy(&bw, t->buf + 2 + 44, 4); }
        CHECK(t && t->len == 52 && t->buf[2 + 38] == 1 && t->buf[2 + 39] == 0x05 && f == 911150 && bw == 250000
              && t->buf[2 + 48] == 7 && t->buf[2 + 49] == 5, "discover 0x82: radio2 trailer (v1, rxtx, 911150 / 250000 / SF7 / CR5)");
        rq[2] = 0x80; rq[4] ^= 1; clearq(); on_receive(rq, 12, 20); t = last_q();
        CHECK(t && t->len == 2 + 38, "no trailer unless asked"); clearq(); }
      // channel spacing warning
      r = cli("set radio2 910.550,62.5,7,5,rx");
      CHECK(r.find("; WARN radio2 overlaps radio1 (6kHz guard); try 910.594MHz") != std::string::npos, "overlap warning with a suggested centre");
      cli("set radio2 mediamesh"); fake_ms += 2100; loop();
      // survives reboot
      setup();
      CHECK(cli("get radio2") == "> 911.15,250,7,5,rxtx" && r2_active() && pre_eff[1] == 48, "radio2 survives reboot");
      xl_init(); login(a, "swordfish", ts_now++, false); clearq();
      // radio2.advert (Halo Keymind Cascade 1.18.0.2/1.18.0.3): periodic flood advert on radio only,
      // radio2 gets its own halfway between
      { auto profs = [&]() { int m = 0; for (int i = 0; i < TXQ_SIZE; i++) if (txq[i].used) m |= 1 << txq[i].prof; return m; };
        auto flood_adv = [&]() { int k = 0; for (int i = 0; i < TXQ_SIZE; i++)
            if (txq[i].used && ((txq[i].buf[0] >> 2) & 15) == PT_ADVERT && (txq[i].buf[0] & 3) != ROUTE_DIRECT) k++; return k; };
        CHECK(cli("get radio2.advert") == "> on", "radio2.advert defaults to on");
        CHECK(cli("set radio2.advert maybe") == "Error: use set radio2.advert on|off", "radio2.advert: on|off only");
        cli("set flood.advert.interval 12"); cli("set radio2.cross on");
        uint32_t up = uptime_s(); clearq();
        next_flood_advert_s = up; uint32_t jt = j_last_flood_ts;
        advert_tick(up);
        CHECK(flood_adv() == 1 && profs() == 1, "periodic flood advert: radio only, even with cross on");
        CHECK(r2_adv_s == up + 6 * 3600UL, "radio2 midpoint scheduled 6 h later (12 h interval)");
        jt = j_last_flood_ts; clearq();
        advert_tick(up + 6 * 3600UL - 1);
        CHECK(queued() == 0, "nothing before the midpoint");
        advert_tick(up + 6 * 3600UL + 5);
        CHECK(flood_adv() == 1 && profs() == 2, "midpoint: flood advert on radio2 only");
        CHECK(j_last_flood_ts == jt && next_flood_advert_s == up + 12 * 3600UL, "midpoint leaves the primary schedule alone");
        clearq(); advert_tick(up + 6 * 3600UL + 10);
        CHECK(queued() == 0, "one radio2 advert per interval");
        // a midpoint missed by more than a minute is skipped
        up = next_flood_advert_s; advert_tick(up); clearq();
        advert_tick(up + 6 * 3600UL + 61);
        CHECK(queued() == 0 && r2_adv_s == 0, "midpoint more than 60 s late: skipped");
        // radio2.advert off: no midpoint, periodic advert follows the usual policy (cross on: both)
        CHECK(cli("set radio2.advert off") == "OK" && cli("get radio2.advert") == "> off", "set radio2.advert off");
        next_flood_advert_s = up; clearq(); advert_tick(up);
        CHECK(flood_adv() == 2 && profs() == 3, "radio2.advert off: periodic advert follows radio2.cross (both)");
        clearq(); advert_tick(up + 6 * 3600UL);
        CHECK(queued() == 0, "radio2.advert off: no midpoint advert");
        // turned off before the midpoint: not sent
        cli("set radio2.advert on"); up = next_flood_advert_s; advert_tick(up); clearq();
        cli("set radio2.advert off"); advert_tick(up + 3600); cli("set radio2.advert on"); advert_tick(up + 3601);
        advert_tick(up + 6 * 3600UL);
        CHECK(flood_adv() == 1 && profs() == 2, "off and on again before the midpoint: still sent");
        clearq(); up = next_flood_advert_s; advert_tick(up); clearq();
        cli("set radio2.advert off"); advert_tick(up + 6 * 3600UL);
        CHECK(queued() == 0, "off at the midpoint: not sent");
        cli("set radio2.advert on");
        // manual advert keeps the usual policy
        clearq(); cli("advert");
        CHECK(profs() == 3, "manual flood advert: usual policy (cross on: both)");
        // the setting survives reboot
        cli("set radio2.advert off"); setup();
        CHECK(cli("get radio2.advert") == "> off", "radio2.advert survives reboot");
        cli("set radio2.advert on"); cli("set radio2.cross off"); cli("set flood.advert.interval 83");
        xl_init(); login(a, "swordfish", ts_now++, false); clearq(); }
      // off
      flood_on(1);
      CHECK(cli("set radio2 off") == "OK - radio2 off", "set radio2 off");
      fake_ms += 2100; loop();
      CHECK(!r2_active() && cur_prof == 0 && radio.f_khz == 910525 && radio.pre == 32 && queued() == 0,
            "off: back on radio only, radio2 copies dropped");
      clearq(); }

    // ── 1.18.0.5: power mode and analog calibration (from vaddieg/meshcore-specter-dx-lr30)
    { CHECK(cli("powersaving deep") == "deep - reboot to apply (8 MHz core, PLL off)" && ext.power == 2
            && cli("powersaving") == "deep", "powersaving deep: 8 MHz, saved");
      CHECK(cli("powersaving fast") == "Error: powersaving on, off or deep" && ext.power == 2, "powersaving: bad value refused");
      setup();
      CHECK(ext.power == 2, "deep survives reboot");
      cli("powersaving off");
      xl_init(); login(a, "swordfish", ts_now++, false); clearq();
      auto mv = [&]() { return (int)battery_mv(); };
      cli("set battery.pin off"); set_vdd(3300);
      CHECK(cli("get battery.vref") == "> 1200 mV (default)" && cli("get battery.offset") == "> 0 mV", "calibration defaults");
      int base = mv();
      CHECK(cli("set battery.vref 1236").find("OK - battery now") == 0 && abs(mv() - base * 1236 / 1200) <= 3, "battery.vref scales the reading");
      CHECK(cli("set battery.vref 1500") == "Error: 1000-1400 mV" && cal.vref_mv == 1236, "battery.vref range");
      cal.vref_mv = 0;
      CHECK(cli("set battery.offset 300").find("OK - battery now") == 0 && abs(mv() - base - 300) <= 3, "battery.offset adds a diode drop to the supply reading");
      std::string r = cli("battery.charged 4.0");
      CHECK(r.find("OK - battery.vref ") == 0 && abs(mv() - 4000) <= 6, "battery.charged 4.0: supply + offset now reads 4.0 V");
      CHECK(cli("battery.charged 4.50").find("Error: reading") == 0, "battery.charged refuses a calibration outside 1000-1400 mV");
      cal.vref_mv = 0; cli("set battery.offset 0");
      cli("set battery.pin pb0"); cli("set battery.divider 2.00"); set_pin_mv(8, 2050, 3300);
      CHECK(cli("battery.charged").find("OK - battery.vref ") == 0 && abs(mv() - 4200) <= 6, "battery.charged (default 4.20) with a divider on PB0");
      CHECK(cli("set battery.offset 200").find("(offset only applies with battery.pin off)") != std::string::npos, "offset ignored with battery.pin");
      cli("set battery.offset 0"); cal.vref_mv = 0; cli("set battery.pin off"); cfg_save();
      int t0 = temp_c();
      CHECK(cli("set temp.offset 3") == std::string("OK - temp now ") + std::to_string(t0 + 3) + " C"
            && cli("get temp") == std::string("> ") + std::to_string(t0 + 3) + " C", "temp.offset");
      CHECK(cli("set temp.offset -13") == "Error: -12 to 12" && cal.temp_off == 3, "temp.offset range");
      cli("set temp.offset 0");
      setup();
      CHECK(cal.vref_mv == 0 && cal.temp_off == 0 && cal.bat_off_mv == 0, "calibration saved and reloaded");
      xl_init(); login(a, "swordfish", ts_now++, false); clearq(); }

    // ── 1.18.0.6: USB firmware updates through the STM32 ROM bootloader
    { CHECK(rcli(a, "bootloader", 1) == "Error: USB console only" && fake_bkp_dr[4] == 0, "bootloader refused over the air");
      CHECK(cli("bootloader") == "OK - bootloader" && fake_bkp_dr[4] == BKP_BOOTLOADER && fake_bkp_dr[2] == BKP_REBOOT_MARK,
            "bootloader (USB): flag set, reset requested");
      CHECK(Serial1.out.find("115200, 8 data bits, even parity") != std::string::npos, "tells you the port settings");
      bool entered = false;
      try { setup(); } catch (BootloaderEntered&) { entered = true; }
      CHECK(entered && fake_bkp_dr[4] == 0, "next boot goes straight to the ROM bootloader, flag cleared");
      entered = false;
      try { setup(); } catch (BootloaderEntered&) { entered = true; }
      CHECK(!entered && r2_active() == r2_active(), "the boot after that is normal");
      xl_init(); login(a, "swordfish", ts_now++, false); clearq(); }

    // ── 1.19.0.1.1: Halo Keymind Cascade 1.19.0.1 ports
    { auto nb = [](int k) { uint8_t v = own_pubkey[0] ^ (uint8_t)(0x21 * k); return v; };
      // direct ACKs are marked seen only once queued
      { clearq(); app.multi_acks = 0;
        for (int i = 0; i < TXQ_SIZE; i++) { txq[i].used = true; txq[i].pri = 0; txq[i].prof = 0; txq[i].len = 10; txq[i].due = fake_ms + 600000; }
        uint8_t pk[] = { (PT_ACK << 2) | ROUTE_DIRECT, 0x02, own_pubkey[0], nb(1), 0x71, 0x72, 0x73, 0x74 };
        on_receive(pk, sizeof(pk), 0);
        clearq(); on_receive(pk, sizeof(pk), 0);
        CHECK(queued() == 1, "ACK dropped on a full queue is relayed when the previous hop resends it");
        clearq(); on_receive(pk, sizeof(pk), 0);
        CHECK(queued() == 0, "once queued, a repeat of the ACK is a duplicate"); clearq(); }
      // ACK retries are cancelled only by the next hop's own copy (exact remaining path)
      { uint8_t c0 = ext.d_count, hd = ext.d_heard; ext.d_count = 2; ext.d_heard = 0;
        for (int i = 0; i < RT_SLOTS; i++) rt[i].used = false;
        uint8_t pk[] = { (PT_ACK << 2) | ROUTE_DIRECT, 0x03, own_pubkey[0], nb(1), nb(2), 0x81, 0x82, 0x83, 0x84 };
        clearq(); on_receive(pk, sizeof(pk), 0);
        CHECK(queued() == 1 && rt_any(), "relayed ACK (2 hops left): retry armed");
        uint8_t ec[] = { (PT_ACK << 2) | ROUTE_DIRECT, 0x01, nb(2), 0x81, 0x82, 0x83, 0x84 };
        uint32_t e0 = stat_echo;
        on_receive(ec, sizeof(ec), 0);
        CHECK(rt_any() && stat_echo == e0, "an echo before our own ACK went out cancels nothing");
        fake_ms += 10000; txq_service(0);
        CHECK(queued() == 0, "our ACK sent");
        uint8_t other[] = { (PT_ACK << 2) | ROUTE_DIRECT, 0x01, nb(3), 0x81, 0x82, 0x83, 0x84 };
        on_receive(other, sizeof(other), 0);
        CHECK(rt_any() && stat_echo == e0, "the same ACK on another return route is not our echo");
        on_receive(ec, sizeof(ec), 0);
        CHECK(!rt_any() && stat_echo == e0 + 1, "the next hop's copy (our path minus its hash) cancels the retry");
        uint8_t tx[] = { (PT_TXT_MSG << 2) | ROUTE_DIRECT, 0x03, own_pubkey[0], nb(1), nb(2), 0xAA, 0xBB, 1, 2, 3, 4 };
        clearq(); on_receive(tx, sizeof(tx), 0); fake_ms += 10000; txq_service(0);
        uint8_t txe[] = { (PT_TXT_MSG << 2) | ROUTE_DIRECT, 0x01, nb(3), 0xAA, 0xBB, 1, 2, 3, 4 };
        on_receive(txe, sizeof(txe), 0);
        CHECK(!rt_any(), "other direct types keep the shorter-path echo rule");
        ext.d_count = c0; ext.d_heard = hd; clearq(); for (int i = 0; i < RT_SLOTS; i++) rt[i].used = false; }
      // Halo Keymind Cascade 1.19.0.2: retries leave room for ACKs, and a retry still facing a busy
      // channel after the wait is dropped instead of forced out
      { uint8_t c0 = ext.d_count, hd = ext.d_heard; ext.d_count = 2; ext.d_heard = 0;
        for (int i = 0; i < RT_SLOTS; i++) rt[i].used = false;
        uint8_t pk[] = { (PT_ACK << 2) | ROUTE_DIRECT, 0x03, own_pubkey[0], nb(1), nb(2), 0x91, 0x92, 0x93, 0x94 };
        auto arm = [&](uint8_t tag) {
          pk[5] = tag; clearq(); on_receive(pk, sizeof(pk), 0); fake_ms += 10000; txq_service(0);
        };
        auto fill = [&](int leave_free) {     // park far-future items until only leave_free slots stay free
          int f = 0; for (int i = 0; i < TXQ_SIZE; i++) f += !txq[i].used;
          for (int i = 0; i < TXQ_SIZE && f > leave_free; i++)
            if (!txq[i].used) { txq[i].used = true; txq[i].rslot = -1; txq[i].pri = 0; txq[i].prof = 0; txq[i].due = fake_ms + 3600000UL; f--; }
        };
        arm(0xA1);
        CHECK(rt_any() && queued() == 0, "reserve: relayed ACK sent, retry armed");
        fill(TXQ_SIZE / 5); uint32_t r0 = stat_retry;
        fake_ms += 10000; rt_service();
        CHECK(!rt_any() && stat_retry == r0 && queued() == TXQ_SIZE - TXQ_SIZE / 5,
              "reserve: with only TXQ_SIZE/5 slots free the retry is dropped, the slot stays for ACKs");
        arm(0xA2); fill(TXQ_SIZE / 5 + 1);
        fake_ms += 10000; rt_service();
        CHECK(stat_retry == r0 + 1 && queued() == TXQ_SIZE - TXQ_SIZE / 5, "reserve: one more free slot and the retry is queued");
        // retry against a channel that stays busy
        for (int i = 0; i < RT_SLOTS; i++) rt[i].used = false;
        arm(0xA3); fake_ms += 10000; rt_service();
        CHECK(queued() == 1 && rt_any(), "busy: retry queued");
        cli("set cad on"); radio.scan_result = RADIOLIB_LORA_DETECTED;
        int tx0 = radio.tx_count;
        for (int i = 0; i < 6; i++) { fake_ms += 1000; txq_service(0); }
        CHECK(radio.tx_count == tx0 && queued() == 0 && !rt_any(), "busy: retry dropped after the 4 s wait, not forced out");
        // the original packet still goes out after the same wait
        pk[5] = 0xA4; clearq(); on_receive(pk, sizeof(pk), 0);
        for (int i = 0; i < 12; i++) { fake_ms += 1000; txq_service(0); }
        CHECK(radio.tx_count == tx0 + 1 && queued() == 0 && rt_any(), "busy: the original ACK is still sent after the wait");
        radio.scan_result = RADIOLIB_CHANNEL_FREE; cli("set cad off");
        ext.d_count = c0; ext.d_heard = hd; clearq(); for (int i = 0; i < RT_SLOTS; i++) rt[i].used = false; }
      CHECK(cli("get radio.chip") == "SX1262", "get radio.chip (1.19.0.2)");
      // TRACE layout
      { uint8_t tr[] = { (PT_TRACE << 2) | ROUTE_DIRECT, 0x00, 1, 2, 3, 4, 5, 6, 7, 8, 0x01, own_pubkey[0], own_pubkey[1], nb(1) };
        clearq(); on_receive(tr, sizeof(tr), 0);
        CHECK(queued() == 0, "TRACE whose route isn't whole 2-byte hashes: dropped");
        uint8_t tr2[] = { (PT_TRACE << 2) | ROUTE_DIRECT, 0x00, 1, 2, 3, 5, 5, 6, 7, 8, 0x01, own_pubkey[0], own_pubkey[1], nb(1), nb(2) };
        clearq(); on_receive(tr2, sizeof(tr2), 0);
        CHECK(queued() == 1, "well-formed 2-byte-hash TRACE: forwarded"); clearq(); }
      // direct.retry.heard floor follows the arrival profile's SF
      { uint8_t s2 = r2.sf; r2.sf = 12; rx_prof = 1;
        CHECK(retry_floor4() == -80, "radio2 at SF12: retry SNR floor -20 dB");
        rx_prof = 0; CHECK(retry_floor4() == 40 - 10 * cfg.sf, "radio: floor from its own SF");
        r2.sf = s2; }
      // CLI reply timestamps are reserved
      { XlClient* c = xl_find(a.pub); c->last_ts = 0; xl_last_unique = 0;
        uint32_t t0 = clock_now();
        uint8_t b[16]; b[0] = TXT_TYPE_CLI_DATA << 2; strcpy((char*)b + 1, "get name");
        req(a, t0, b, 9, PT_TXT_MSG);
        uint32_t rt_ts = 0; bool got = false;
        for (int i = 0; i < TXQ_SIZE; i++) { Pkt p; uint8_t d[220];
            if (txq[i].used && open_reply(&txq[i], a, p, d) > 5 && p.ptype == PT_TXT_MSG) { memcpy(&rt_ts, d, 4); got = true; } }
        CHECK(got && rt_ts != t0 && now_unique() > rt_ts, "CLI reply in the command's second: a new reserved timestamp (no wire-hash reuse)");
        clearq(); }
      // region unknown / wildcard exceptions / #BlackHole86 sink
      { while (cfg.num_regions) { char b[40]; sprintf(b, "region remove %s", cfg.regions[cfg.num_regions - 1]); cli(b); }
        uint8_t seq = 0;
        auto scoped = [&](const char* scope, uint8_t ptype, uint8_t prof) {
            uint8_t key[16]; region_key_for(scope, key);
            uint8_t pl[16]; seq++; for (int i = 0; i < 16; i++) pl[i] = (uint8_t)(seq * 7 + i);
            uint16_t tc = transport_code(key, ptype, pl, 16);
            uint8_t pk[40]; int n = 0; pk[n++] = (uint8_t)((ptype << 2) | ROUTE_TRANSPORT_FLOOD);
            memcpy(pk + n, &tc, 2); n += 2; pk[n++] = 0; pk[n++] = 0; pk[n++] = 1; pk[n++] = nb(4);
            memcpy(pk + n, pl, 16); n += 16;
            clearq(); rx_prof = prof; on_receive(pk, n, 0); rx_prof = 0;
            for (int i = 0; i < RT_SLOTS; i++) rt[i].used = false;
            int q = queued(); clearq(); return q; };
        auto unscoped = [&](uint8_t ptype) {
            uint8_t pl[16]; seq++; for (int i = 0; i < 16; i++) pl[i] = (uint8_t)(seq * 7 + i);
            return region_gate(0, ptype, pl, 16) == NULL; };
        CHECK(cli("region unknown") == "auto", "region unknown: defaults to auto");
        CHECK(scoped("nowhere", PT_GRP_TXT, 0) == 1 && scoped("nowhere", PT_TXT_MSG, 0) == 1,
              "auto, no named regions: unknown-scope channel / peer text forwarded");
        CHECK(scoped("nowhere", PT_GRP_DATA, 0) == 0, "auto, radio: other unknown-scope types dropped");
        CHECK(scoped("nowhere", PT_GRP_DATA, 1) == 1, "auto, radio2: every unknown-scope type forwarded");
        cli("region put pnw");
        CHECK(scoped("nowhere", PT_GRP_TXT, 0) == 0 && scoped("pnw", PT_GRP_DATA, 0) == 1,
              "auto with a named region: unknown scopes dropped on radio, known ones forwarded");
        CHECK(scoped("nowhere", PT_GRP_DATA, 1) == 1, "auto with a named region: radio2 still forwards unknown scopes");
        CHECK(cli("region unknown allow") == "OK" && cli("region unknown") == "allow", "region unknown allow");
        CHECK(scoped("nowhere", PT_GRP_TXT, 0) == 1 && scoped("nowhere", PT_GRP_DATA, 1) == 0, "allow: text only, on both radios");
        cli("region unknown all");
        CHECK(scoped("nowhere", PT_GRP_DATA, 0) == 1, "all: every type");
        cli("region put closed"); cli("region denyf closed");
        CHECK(scoped("closed", PT_GRP_TXT, 0) == 0, "a scope matching a flood-denied region is never let through");
        uint8_t bh[16]; region_key_for("BlackHole86", bh);
        CHECK(!memcmp(bh, blackhole_key, 16), "#BlackHole86 key is SHA-256 of the name");
        cli("region put BlackHole86");
        CHECK(scoped("BlackHole86", PT_GRP_TXT, 0) == 0, "#BlackHole86 is a sink, even when allowed and with unknown=all");
        cli("region unknown deny");
        CHECK(scoped("nowhere", PT_GRP_TXT, 1) == 0 && scoped("pnw", PT_GRP_TXT, 0) == 1, "deny: only known scopes");
        CHECK(cli("region unknown maybe") == "Err - use auto, allow, deny or all" && cli("region unknown all x") == "Err - use auto, allow, deny or all",
              "region unknown: bad mode refused");
        cli("region unknown all"); cli("region save"); setup();
        CHECK(cli("region unknown") == "all", "region unknown survives reboot (region save)");
        xl_init(); login(a, "swordfish", ts_now++, false); clearq();
        // wildcard
        CHECK(cli("region denyf *") == "OK" && cli("region get *") == " * " && !unscoped(PT_GRP_TXT), "region denyf *: unscoped floods denied");
        CHECK(cli("region denyf * except-text") == "OK" && cli("region get *") == " * except-text"
              && unscoped(PT_GRP_TXT) && unscoped(PT_TXT_MSG) && !unscoped(PT_ADVERT) && !unscoped(PT_GRP_DATA), "except-text: unscoped text still forwarded");
        CHECK(cli("region denyf * except-advert") == "OK" && cli("region get *") == " * except-advert"
              && unscoped(PT_ADVERT) && !unscoped(PT_GRP_TXT), "except-advert replaces the previous selection");
        CHECK(cli("region denyf * except-text except-advert") == "OK" && cli("region get *") == " * except-text except-advert"
              && unscoped(PT_ADVERT) && unscoped(PT_GRP_TXT) && !unscoped(PT_GRP_DATA), "both exceptions");
        CHECK(cli("region").find("*^ except-text except-advert\n") == 0, "region tree shows the wildcard exceptions");
        CHECK(cli("region allowf * except-text") == "Err - use region denyf * [except-text] [except-advert]"
              && cli("region denyf pnw except-text") == "Err - use region denyf * [except-text] [except-advert]"
              && cli("region denyf * except-text except-text") == "Err - use region denyf * [except-text] [except-advert]",
              "exceptions only on denyf *, once each");
        CHECK(cli("region denyf *") == "OK" && cli("region get *") == " * ", "plain denyf * clears the exceptions");
        CHECK(cli("region allowf *") == "OK" && cli("region get *") == " * F" && unscoped(PT_GRP_DATA), "allowf * restores");
        cli("region unknown auto");
        while (cfg.num_regions) { char b[40]; sprintf(b, "region remove %s", cfg.regions[cfg.num_regions - 1]); cli(b); }
        cli("region save"); }
    }

    // ── 1.19.0.3.1: TX queue expiry (MeshCore dev 6b5494829)
    { clearq(); for (int i = 0; i < RT_SLOTS; i++) rt[i].used = false; xl_err_flags = 0;
      uint8_t pk[] = { (PT_GRP_TXT << 2) | ROUTE_FLOOD, 1, 0x45, 0x71, 9, 8, 7, 6, 5, 4, 3, 2, 1, 0 };
      on_receive(pk, sizeof(pk), 0);
      CHECK(queued() == 1, "(flood queued)");
      TxItem* t = last_q(); t->due = fake_ms + 70000;                // held back, e.g. by the airtime budget
      Pkt p; parse(pk, sizeof(pk), p); uint8_t h[8]; packet_hash(h, p.ptype, 0, p.payload, p.payload_len);
      fake_ms += 60000; txq_service(0);
      CHECK(queued() == 1 && was_seen(h), "queued 60 s: still kept");
      fake_ms += 1; uint32_t e0 = stat_expired; txq_service(0);
      CHECK(queued() == 0 && stat_expired == e0 + 1 && !was_seen(h) && (xl_err_flags & ERR_EVENT_PKT_EXPIRED),
            "queued over 60 s: dropped, seen entry cleared, ERR_EVENT_PKT_EXPIRED set");
      bool slots_free = true; for (int i = 0; i < RT_SLOTS; i++) slots_free &= !rt[i].used;
      CHECK(slots_free, "its retry slot is freed too");
      clearq(); on_receive(pk, sizeof(pk), 0);
      CHECK(queued() == 1, "a later copy of the expired packet is forwarded again");
      clearq(); for (int i = 0; i < RT_SLOTS; i++) rt[i].used = false; xl_err_flags = 0; }

    // ── 1.19.0.3.1: status err_events ERR_EVENT_WATCHDOG_RESET (MeshCore dev 2dbe0561f)
    { const char* w0 = reset_why; reset_why = "watchdog";
      xl_init(); login(a, "swordfish", ts_now++, false); clearq();
      uint8_t s[] = { REQ_TYPE_GET_STATUS, 0, 0, 0, 0 }; Pkt p;
      req(a, ts_now++, s, sizeof(s), PT_REQ);
      uint8_t d[200]; int m = open_reply(last_q(), a, p, d); uint16_t ev = 0; memcpy(&ev, d + 44, 2);
      CHECK(m >= 56 && ev == ERR_EVENT_WATCHDOG_RESET, "status err_events: watchdog reset flagged");
      reset_why = w0; clearq();
      req(a, ts_now++, s, sizeof(s), PT_REQ);
      m = open_reply(last_q(), a, p, d); memcpy(&ev, d + 44, 2);
      CHECK(m >= 56 && ev == 0, "status err_events: not after other resets"); clearq(); }

    // ── 1.19.0.3.1: protected receive (Halo Keymind Cascade 1.19.0.3, hasProtectedReceive)
    { clearq(); for (int i = 0; i < RT_SLOTS; i++) rt[i].used = false;
      uint8_t pk[] = { (PT_GRP_TXT << 2) | ROUTE_FLOOD, 1, 0x45, 0x72, 9, 8, 7, 6, 5, 4, 3, 2, 1, 0 };
      on_receive(pk, sizeof(pk), 0);
      TxItem* t = last_q(); t->due = fake_ms; t->busy_since = fake_ms - 5000;   // busy for 5 s already
      int tx0 = radio.tx_count; hdr_latched = false; header_seen = true; activity_at = fake_ms - 100;
      radio.irq = RADIOLIB_SX126X_IRQ_HEADER_VALID;
      txq_service(radio.getIrqFlags() & ~RADIOLIB_SX126X_IRQ_TX_DONE);
      CHECK(radio.tx_count == tx0 && queued() == 1, "past the 4 s busy ceiling, a packet still arriving isn't cut off");
      radio.irq = 0; activity_at = 0; header_seen = false; t->due = fake_ms; t->busy_since = fake_ms - 5000;
      more.cad = 1; radio.scan_result = RADIOLIB_LORA_DETECTED;
      txq_service(0);
      CHECK(radio.tx_count == tx0 + 1, "plain channel activity (CAD) past the ceiling: sent, as before");
      more.cad = 0; radio.scan_result = RADIOLIB_CHANNEL_FREE; clearq(); for (int i = 0; i < RT_SLOTS; i++) rt[i].used = false; }

    // ── 1.19.0.3.1: stale deadlines after 24.8 days of uptime
    { uint32_t m0 = fake_ms;
      fake_ms = 0x80000010UL; console_until = 0; xl_lock_until = 30001;   // boot-time values, 24.8 days on
      CHECK((int32_t)(millis() - console_until) < 0, "(without the rebase, the console would look busy)");
      stale_rebase(console_until); stale_rebase(xl_lock_until);
      CHECK((int32_t)(millis() - console_until) >= 0 && xl_login_allowed(), "stale console deadline and login lockout retired");
      fake_ms = 0x80000010UL; uint32_t fut = fake_ms + 30000; console_until = fut; stale_rebase(console_until);
      CHECK(console_until == fut, "a real deadline ahead is left alone");
      console_until = fake_ms - 0x50000000UL; stale_rebase(console_until);
      CHECK(console_until == fake_ms - 1, "one left 15 days behind is moved to just passed");
      console_until = 0; xl_lock_until = 0; xl_lg_n = 0; fake_ms = m0; }

    // ── 1.19.0.3.1: SX1262 AGC lockup workaround, retained through warm sleep
    { Module* md = radio.m;
      CHECK(md->regs[0x08A3] == 0x01, "AGC patch: register 0x08A3 keeps only bit 0 (ST mode)");
      CHECK(md->regs[0x029F] >= 1 && md->regs[0x02A0 + 2 * (md->regs[0x029F] - 1)] == 0x08
            && md->regs[0x02A1 + 2 * (md->regs[0x029F] - 1)] == 0xA3, "AGC patch: 0x08A3 on the retention list");
      cli("set radio.rxgain on");
      CHECK(md->regs[0x029F] == 2 && md->regs[0x02A0] == 0x08 && md->regs[0x02A1] == 0xAC && md->regs[0x02A2] == 0x08
            && md->regs[0x02A3] == 0xA3, "set radio.rxgain: RX gain and AGC patch both retained");
      cli("set radio.rxgain on");
      CHECK(md->regs[0x029F] == 2, "no duplicate entries");
      md->regs[0x029F] = 4; md->regs[0x02A0] = 0x07; md->regs[0x02A1] = 0x36; md->regs[0x02A2] = 0x07; md->regs[0x02A3] = 0x37;
      md->regs[0x02A4] = 0x07; md->regs[0x02A5] = 0x38; md->regs[0x02A6] = 0x07; md->regs[0x02A7] = 0x39;
      CHECK(!radio.agcPatch() && md->regs[0x029F] == 4 && md->regs[0x02A0] == 0x07, "full retention list: left as it is, reported");
      cli("set radio.rxgain off"); }

    // ── packets for other nodes are untouched
    { uint8_t pl[40]; pl[0] = own_pubkey[0] ^ 1; pl[1] = 5; memset(pl + 2, 0xAB, 18);
      uint8_t pk[64]; int n = mk_pkt(pk, (PT_REQ << 2) | ROUTE_FLOOD, &hop, 1, pl, 20);
      clearq(); on_receive(pk, n, 20);
      CHECK(queued() == 1, "REQ for another node still forwarded"); clearq(); }

    // ── half-flashed guard
    { CHECK(xl_magic_word == XL_MAGIC, "upper-half marker present"); }

    printf("\n%d failure(s)\n", fails);
    return fails ? 1 : 0;
}
