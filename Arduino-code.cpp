#include <SPI.h>
#include <Ethernet.h>
#include <EthernetUdp.h>

byte mac[] = { 0xDE, 0xAD, 0xBE, 0xEF, 0xFE, 0xED };

IPAddress destIP(192, 168, 1, 2);        // your PC on test router
IPAddress arduino_ip(192, 168, 1, 177);  // Arduino's IP
IPAddress dns(8, 8, 8, 8);
IPAddress gateway(192, 168, 1, 1);
IPAddress subnet(255, 255, 255, 0);

unsigned int destPort = 5005;
EthernetUDP udp;

unsigned long lastVideoSend = 0;
unsigned long lastCtrlSend  = 0;

const unsigned long VIDEO_INTERVAL = 33;
const int VIDEO_SIZE = 300;
const unsigned long CTRL_INTERVAL = 500;
const int CTRL_SIZE = 12;

uint8_t videoPayload[VIDEO_SIZE];
uint8_t ctrlPayload[CTRL_SIZE];
uint16_t seqNum = 0;

void setup() {
  Serial.begin(9600);
  while (!Serial);

  Ethernet.init(10);
  Ethernet.begin(mac, arduino_ip, dns, gateway, subnet);
  delay(500);

  if (Ethernet.hardwareStatus() == EthernetNoHardware) {
    Serial.println("ERROR: Shield not found! Check seating.");
    while (true) delay(1);
  }
  if (Ethernet.linkStatus() == LinkOFF) {
    Serial.println("WARNING: Ethernet cable not connected.");
  }

  udp.begin(8888);
  Serial.print("Arduino IP: ");
  Serial.println(Ethernet.localIP());
  Serial.print("Sending to: ");
  Serial.print(destIP);
  Serial.print(":");
  Serial.println(destPort);
  Serial.println("Sending traffic — watch Serial Monitor.");

  memcpy(videoPayload, "VIDEO|", 6);
  for (int i = 6; i < VIDEO_SIZE; i++) videoPayload[i] = 0xAB;

  memcpy(ctrlPayload, "CTRL|", 5);
  for (int i = 5; i < CTRL_SIZE; i++) ctrlPayload[i] = 0xCD;
}

void loop() {
  unsigned long now = millis();

  if (now - lastVideoSend >= VIDEO_INTERVAL) {
    videoPayload[6] = (seqNum >> 8) & 0xFF;
    videoPayload[7] = seqNum & 0xFF;
    udp.beginPacket(destIP, destPort);
    udp.write(videoPayload, VIDEO_SIZE);
    udp.endPacket();
    lastVideoSend = now;
    Serial.print("VIDEO #"); Serial.println(seqNum);
  }

  if (now - lastCtrlSend >= CTRL_INTERVAL) {
    ctrlPayload[5] = (seqNum >> 8) & 0xFF;
    ctrlPayload[6] = seqNum & 0xFF;
    udp.beginPacket(destIP, destPort);
    udp.write(ctrlPayload, CTRL_SIZE);
    udp.endPacket();
    lastCtrlSend = now;
    Serial.print("CTRL  #"); Serial.println(seqNum);
  }

  seqNum++;
  Ethernet.maintain();
}