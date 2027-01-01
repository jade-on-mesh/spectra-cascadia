#pragma once
#include <Arduino.h>
#define RADIOLIB_NC 0xFFFFFFFF
#define RADIOLIB_ERR_NONE 0
#define RADIOLIB_CHANNEL_FREE (-15)
#define RADIOLIB_LORA_DETECTED (-702)
#define RADIOLIB_ERR_SPI_CMD_FAILED -707
#define RADIOLIB_ERR_SPI_CMD_INVALID -706
#define RADIOLIB_ERR_TX_TIMEOUT -5
#define RADIOLIB_ERR_PACKET_TOO_LONG -4
#define RADIOLIB_ERR_CRC_MISMATCH -7
#define RADIOLIB_SX126X_RX_TIMEOUT_INF 0xFFFFFF
typedef uint32_t RadioLibIrqFlags_t;
#define RADIOLIB_IRQ_RX_DEFAULT_FLAGS 0
#define RADIOLIB_IRQ_RX_DEFAULT_MASK 0
#define RADIOLIB_IRQ_PREAMBLE_DETECTED 3
#define RADIOLIB_IRQ_TIMEOUT 9
#define RADIOLIB_SX126X_IRQ_TIMEOUT 0x200
#define RADIOLIB_SX126X_IRQ_CRC_ERR 0x40
#define RADIOLIB_SX126X_IRQ_HEADER_ERR 0x20
#define RADIOLIB_SX126X_IRQ_HEADER_VALID 0x10
#define RADIOLIB_SX126X_IRQ_SYNC_WORD_VALID 0x8
#define RADIOLIB_SX126X_IRQ_PREAMBLE_DETECTED 0x4
#define RADIOLIB_SX126X_IRQ_RX_DONE 0x2
#define RADIOLIB_SX126X_IRQ_TX_DONE 0x1
#define RADIOLIB_SX126X_CMD_GET_RSSI_INST 0x15
#ifndef MSBFIRST
#define MSBFIRST 1
#endif
#ifndef SPI_MODE0
#define SPI_MODE0 0
#endif
struct SPISettings { SPISettings(uint32_t, int, int) {} };
struct Module {
  Module(uint32_t,uint32_t,uint32_t,uint32_t,FakeSPI&) { reset(); } Module(uint32_t,uint32_t,uint32_t,uint32_t,FakeSPI&,SPISettings) { reset(); }
  uint8_t crc_reg = 0x10;
  uint8_t regs[0x1000];                                   // SX1262 register space (0x076B reads crc_reg)
  int reg_writes = 0;
  void reset() { memset(regs, 0, sizeof(regs)); regs[0x08A3] = 0x95; }   // arbitrary power-on value
  uint8_t SPIreadRegister(uint32_t a) { return a == 0x076B ? crc_reg : regs[a & 0xFFF]; }
  void SPIreadRegisterBurst(uint32_t a, size_t n, uint8_t* d) { for (size_t i = 0; i < n; i++) d[i] = SPIreadRegister(a + i); }
  void SPIwriteRegisterBurst(uint32_t a, const uint8_t* d, size_t n) { for (size_t i = 0; i < n; i++) regs[(a + i) & 0xFFF] = d[i]; reg_writes++; }
  void SPIwriteRegister(uint32_t a, uint8_t v) { regs[a & 0xFFF] = v; reg_writes++; }
  int16_t SPIreadStream(uint16_t, uint8_t* d, size_t) { *d = 220; return 0; } };
struct SX1262 {
  Module* m;
  SX1262(Module* mm) : m(mm) {}
  int begin(float f,float b,int s,int,int,int,int p,float,bool) { m->reset(); f_khz = (uint32_t)(f * 1000.0f + 0.5f); bw_hz = (uint32_t)(b * 1000.0f + 0.5f); sf = s; pre = p; return 0; }
  void setRfSwitchPins(int,int) {}
  void setCRC(int) {}
  uint64_t getTimeOnAir(size_t len) { return (uint64_t)(len * 2000 + 40000); } // ~2ms/byte fake
  int rx_cont = 0, rx_duty = 0, duty_pre = 0;
  int startReceive(uint32_t,uint32_t,uint32_t,size_t) { rx_cont++; return 0; }
  int16_t startReceiveDutyCycleAuto(uint16_t pre, uint16_t, uint32_t, uint32_t) { rx_duty++; duty_pre = pre; return 0; }
  uint32_t irq = 0;
  int irq_reads = 0;
  uint32_t getIrqFlags() { irq_reads++; return irq | RADIOLIB_SX126X_IRQ_TX_DONE; }
  int clearIrqFlags(uint32_t f) { irq &= ~f; return 0; }
  int standby() { return 0; }
  uint8_t last_tx[256]; size_t last_tx_len = 0; int tx_count = 0;
  int startTransmit(const uint8_t* b, size_t n) { memcpy(last_tx, b, n); last_tx_len = n; tx_count++; return 0; }
  int finishTransmit() { return 0; }
  uint8_t randomByte() { return 0x5A; }
  uint8_t rx_buf[256]; size_t rx_len = 0;   // next received packet
  size_t getPacketLength() { return rx_len; }
  int readData(uint8_t* d, size_t n) { memcpy(d, rx_buf, n); return 0; }
  float getSNR() { return 0; }
  float getRSSI() { return 0; }
  int16_t setOutputPower(int) { return 0; }
  bool boosted = false; int sleeps = 0; int scans = 0; int16_t scan_result = RADIOLIB_CHANNEL_FREE;
  int16_t scanChannel() { scans++; return scan_result; }
  int16_t setRxBoostedGainMode(bool b, bool persist = true) {   // as RadioLib: replaces the retention list
    boosted = b; m->regs[0x08AC] = b ? 0x96 : 0x94;
    if (persist) { const uint8_t d[] = { 1, 0x08, 0xAC }; m->SPIwriteRegisterBurst(0x029F, d, 3); }
    return 0; }
  int16_t sleep(bool = true) { sleeps++; return 0; }
  int last_cr = 5; int16_t setCodingRate(int c) { last_cr = c; return 0; }
  // radio2: what the radio is tuned to (kHz / Hz as integers for easy checks)
  uint32_t f_khz = 0, bw_hz = 0; int sf = 0; int pre = 0; int tunes = 0; int16_t tune_err = 0;
  int16_t setFrequency(float f, bool) { if (tune_err) return tune_err; f_khz = (uint32_t)(f * 1000.0f + 0.5f); tunes++; return 0; }
  int16_t setBandwidth(float b) { bw_hz = (uint32_t)(b * 1000.0f + 0.5f); return 0; }
  int16_t setSpreadingFactor(int s) { sf = s; return 0; }
  int16_t setPreambleLength(size_t p) { pre = (int)p; return 0; }
protected:
  uint32_t getPacketStatus() { return 0; }
  Module* getMod() { return m; }
public:
};
