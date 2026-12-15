/*
  Network Guardian - Arduino IDE 2.x entry point

  Open this sketch folder in Arduino IDE:
    arduino/NetworkGuardian/

  The shared firmware remains in src/main.cpp so PlatformIO and Arduino IDE
  build the same implementation. The local secrets.h shim includes the
  private configuration from the repository's include/ directory.
*/
#include "../../src/main.cpp"
