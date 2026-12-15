#pragma once
#include <Arduino.h>

// Copy to secrets.h. Never commit secrets.h.
#define WIFI_SSID "EVENT_WIFI_SSID"
#define WIFI_PASSWORD "CHANGE_ME_WIFI_PASSWORD"

// Example event LAN: router 192.168.50.1/24, ESP32 reserved as .2.
// Exclude this address from the router DHCP pool.
static const IPAddress DEVICE_IP(192, 168, 50, 2);
static const IPAddress GATEWAY_IP(192, 168, 50, 1);
static const IPAddress SUBNET_MASK(255, 255, 255, 0);
static const IPAddress DNS_UPSTREAM(1, 1, 1, 1);

// Replace with a long unique password before deployment.
#define ADMIN_PASSWORD "CHANGE_THIS_TO_A_LONG_RANDOM_PASSWORD"
