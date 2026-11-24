#include <cstdio>
#include <cstring>
#include <iostream>
#include <iterator>
#include <string>

#include <termios.h>
#include <unistd.h>

#include <openssl/crypto.h>

#include "../src/crypto.h"

namespace {

bool readLine(FILE* tty, const char* prompt, std::string& out) {
  std::cerr << prompt;
  std::cerr.flush();
  char buf[4096];
  if (!fgets(buf, sizeof(buf), tty)) {
    OPENSSL_cleanse(buf, sizeof(buf));
    return false;
  }
  size_t len = strlen(buf);
  while (len > 0 && (buf[len - 1] == '\n' || buf[len - 1] == '\r')) {
    --len;
  }
  out.assign(buf, len);
  OPENSSL_cleanse(buf, sizeof(buf));
  return true;
}

}

int main() {
  FILE* tty = fopen("/dev/tty", "r");
  if (!tty) {
    std::cerr << "Error: cannot open /dev/tty for passphrase input." << std::endl;
    return 1;
  }

  int ttyfd = fileno(tty);
  termios oldt;
  bool haveattr = tcgetattr(ttyfd, &oldt) == 0;
  if (haveattr) {
    termios newt = oldt;
    newt.c_lflag &= ~ECHO;
    tcsetattr(ttyfd, TCSANOW, &newt);
  }

  std::string pass;
  std::string confirm;
  bool ok = readLine(tty, "Passphrase: ", pass);
  if (ok) {
    std::cerr << std::endl;
    ok = readLine(tty, "Confirm passphrase: ", confirm);
  }
  std::cerr << std::endl;
  if (haveattr) {
    tcsetattr(ttyfd, TCSANOW, &oldt);
  }
  fclose(tty);

  bool match = ok && pass == confirm;
  OPENSSL_cleanse(&confirm[0], confirm.size());
  if (!match) {
    OPENSSL_cleanse(&pass[0], pass.size());
    std::cerr << "Error: passphrases do not match." << std::endl;
    return 1;
  }

  std::string plain((std::istreambuf_iterator<char>(std::cin)), std::istreambuf_iterator<char>());
  Core::BinaryData indata(plain.begin(), plain.end());
  OPENSSL_cleanse(&plain[0], plain.size());
  Core::BinaryData passdata(pass.begin(), pass.end());
  OPENSSL_cleanse(&pass[0], pass.size());

  Core::BinaryData encrypted;
  Crypto::encrypt(indata, passdata, encrypted);
  OPENSSL_cleanse(passdata.data(), passdata.size());
  OPENSSL_cleanse(indata.data(), indata.size());
  if (encrypted.empty()) {
    std::cerr << "Error: encryption failed." << std::endl;
    return 1;
  }

  Core::BinaryData encoded;
  Crypto::base64Encode(encrypted, encoded);
  OPENSSL_cleanse(encrypted.data(), encrypted.size());
  if (encoded.empty()) {
    std::cerr << "Error: base64 encoding failed." << std::endl;
    return 1;
  }

  size_t written = fwrite(encoded.data(), 1, encoded.size(), stdout);
  OPENSSL_cleanse(encoded.data(), encoded.size());
  if (written != encoded.size()) {
    std::cerr << "Error: failed to write encrypted data." << std::endl;
    return 1;
  }
  return 0;
}
