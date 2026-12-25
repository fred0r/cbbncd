#include <unistd.h>
#include <sys/types.h>
#include <sys/stat.h>
#include <sys/resource.h>
#include <sys/mman.h>
#include <fcntl.h>
#include <termios.h>
#ifdef __linux
#include <sys/prctl.h>
#endif

#include <cstdlib>
#include <cstdio>
#include <cstring>
#include <iostream>
#include <list>
#include <string>
#include <sstream>

#include <openssl/crypto.h>

#include "core/workmanager.h"
#include "core/tickpoke.h"
#include "core/iomanager.h"
#include "core/sslmanager.h"
#include "core/types.h"

#include "bnc/bnc.h"

#include "address.h"
#include "crypto.h"
#include "globalcontext.h"
#include "listenportmanager.h"
#include "util.h"
#include "version.h"

namespace {

void disableCoreDumps() {
  struct rlimit rl = {0, 0};
  setrlimit(RLIMIT_CORE, &rl);
#ifdef __linux
  prctl(PR_SET_DUMPABLE, 0);
#endif
}

struct Configuration {
  int listenport = 65432;
  std::list<Address> siteaddrs;
  bool ident = true;
  bool noidnt = false;
  bool bind = false;
  std::string ipif = "0.0.0.0";
  bool traffic = false;
  bool nat = false;
  std::list<Address> natips;
  int pasvportfirst = 50000;
  int pasvportlast = 50100;
  std::string cert;
  std::string key;
  std::string mldsacert;
  std::string mldsakey;
  std::string slhdsacert;
  std::string slhdsakey;
  std::string tlsgroups = "X25519:secp256r1:secp384r1:secp521r1";
};

void showInput(bool show) {
  termios tty;
  tcgetattr(STDIN_FILENO, &tty);
  if (show) {
    tty.c_lflag |= ECHO;
  }
  else {
    tty.c_lflag &= ~ECHO;
  }
  tcsetattr(STDIN_FILENO, TCSANOW, &tty);
}

Core::BinaryData getPassphrase() {
  std::cerr << "Passphrase: ";
  showInput(false);
  std::string passphrase;
  std::getline(std::cin, passphrase);
  std::cerr << std::endl;
  showInput(true);
  Core::BinaryData result(passphrase.begin(), passphrase.end());
  OPENSSL_cleanse(&passphrase[0], passphrase.size());
  return result;
}

void daemonize() {
  pid_t pid;
  if ((pid = fork())) {
    std::cerr << "Started in daemon mode as pid " <<  pid << "." << std::endl;
    exit(0);
  }
  setsid();
  chdir("/");
  umask(0);
  close(STDIN_FILENO);
  close(STDOUT_FILENO);
  close(STDERR_FILENO);
  open("/dev/null", O_RDONLY);
  open("/dev/null", O_WRONLY);
  open("/dev/null", O_WRONLY);
}

Configuration parseData(const std::string& data) {
  Configuration cfg;
  std::list<std::string> params = util::split(data, ";");
  for (const std::string& param : params) {
    size_t sep = param.find("=");
    std::string key = param.substr(0, sep);
    std::string value = param.substr(sep + 1);
    if (key == "port") {
      try {
        long portval = std::stol(value);
        if (portval < 1 || portval > 65535) {
          std::cerr << "Error: Port out of range (1-65535). Exiting." << std::endl;
          exit(1);
        }
        cfg.listenport = portval;
      }
      catch (const std::exception&) {
        std::cerr << "Error: Invalid port value. Exiting." << std::endl;
        exit(1);
      }
    }
    else if (key == "host") {
      cfg.siteaddrs = parseAddresses(value);
    }
    else if (key == "ident") {
      cfg.ident = value == "true";
    }
    else if (key == "noidnt") {
      cfg.noidnt = value == "true";
    }
    else if (key == "bind") {
      cfg.bind = value == "true";
    }
    else if (key == "ipif") {
      cfg.ipif = value;
    }
    else if (key == "traffic") {
      cfg.traffic = value == "true";
    }
    else if (key == "nat") {
      cfg.nat = value == "true";
    }
    else if (key == "natip") {
      cfg.natips = parseAddresses(value);
    }
    else if (key == "pasvportrange") {
      std::list<std::string> tokens = util::split(value, "-");
      try {
        long first = std::stol(tokens.front());
        long last = std::stol(tokens.back());
        if (first < 1 || first > 65535 || last < 1 || last > 65535) {
          std::cerr << "Error: Passive port range out of range (1-65535). Exiting." << std::endl;
          exit(1);
        }
        if (first > last) {
          std::cerr << "Error: Passive port range start must not exceed end. Exiting." << std::endl;
          exit(1);
        }
        cfg.pasvportfirst = first;
        cfg.pasvportlast = last;
      }
      catch (const std::exception&) {
        std::cerr << "Error: Invalid passive port range. Exiting." << std::endl;
        exit(1);
      }
    }
    else if (key == "cert") {
      cfg.cert = value;
    }
    else if (key == "key") {
      cfg.key = value;
    }
    else if (key == "mldsacert") {
      cfg.mldsacert = value;
    }
    else if (key == "mldsakey") {
      cfg.mldsakey = value;
    }
    else if (key == "slhdsacert") {
      cfg.slhdsacert = value;
    }
    else if (key == "slhdsakey") {
      cfg.slhdsakey = value;
    }
    else if (key == "tlsgroups" || key == "tls_groups" || key == "curveslist" || key == "curves_list") {
      if (!value.empty()) {
        cfg.tlsgroups = value;
      }
    }
  }
  if (cfg.siteaddrs.empty()) {
    std::cerr << "Error: No target host specified. Exiting." << std::endl;
    exit(1);
  }
  for (const Address& addr : cfg.siteaddrs) {
    if (addr.host.empty()) {
      std::cerr << "Error: Invalid target host specified. Exiting." << std::endl;
      exit(1);
    }
  }
  return cfg;
}

bool loadCertKeyPair(const std::string& certb64, const std::string& keyb64, const std::string& label) {
  if (certb64.empty() != keyb64.empty()) {
    std::cerr << "Error: both " << label << " certificate and key must be provided. Exiting." << std::endl;
    return false;
  }
  if (certb64.empty()) {
    return true;
  }
  Core::BinaryData certdata;
  Core::BinaryData keydata;
  Crypto::base64Decode(Core::BinaryData(certb64.begin(), certb64.end()), certdata);
  Crypto::base64Decode(Core::BinaryData(keyb64.begin(), keyb64.end()), keydata);
  bool ok = Core::SSLManager::addCertKeyPair(keydata, certdata);
  OPENSSL_cleanse(keydata.data(), keydata.size());
  OPENSSL_cleanse(certdata.data(), certdata.size());
  if (!ok) {
    std::cerr << "Error: failed to load " << label << " certificate and private key. Exiting." << std::endl;
  }
  return ok;
}

}

int main(int argc, char** argv) {
  disableCoreDumps();
  bool daemon = false;
  if (argc >= 2) {
    if (!strcmp(argv[1], "-d") || !strcmp(argv[1], "--daemon")) {
      daemon = true;
    }
    else {
      std::cerr << "Usage: ./cbbncd [-d]" << std::endl << "  -d, --daemon    Start in daemon mode"  << std::endl;
      return 1;
    }
  }
  std::string data = BNCDATA;
  if (data.find(";") == std::string::npos) {
    Core::BinaryData passphrase = getPassphrase();
    bool locked = false;
    if (!passphrase.empty()) {
      locked = (mlock(passphrase.data(), passphrase.size()) == 0);
    }
    Core::BinaryData decodeddata;
    Crypto::base64Decode(Core::BinaryData(data.begin(), data.end()), decodeddata);
    bool islegacy = decodeddata.size() >= 8 &&
                    memcmp(decodeddata.data(), "Salted__", 8) == 0;
    Core::BinaryData decrypteddata;
    Crypto::decrypt(decodeddata, passphrase, decrypteddata);
    OPENSSL_cleanse(passphrase.data(), passphrase.size());
    if (locked) {
      munlock(passphrase.data(), passphrase.size());
    }
    OPENSSL_cleanse(decodeddata.data(), decodeddata.size());
    if (decrypteddata.empty()) {
      std::cerr << "Error: Passphrase invalid or data tampered. Exiting." << std::endl;
      OPENSSL_cleanse(decodeddata.data(), decodeddata.size());
      exit(1);
    }
    if (islegacy && !Crypto::isMostlyASCII(decrypteddata)) {
      std::cerr << "Error: Passphrase invalid. Exiting." << std::endl;
      OPENSSL_cleanse(decrypteddata.data(), decrypteddata.size());
      exit(1);
    }
    data = std::string(decrypteddata.begin(), decrypteddata.end());
    OPENSSL_cleanse(decrypteddata.data(), decrypteddata.size());
  }
  Configuration cfg = parseData(data);
  OPENSSL_cleanse(&data[0], data.size());

  std::cerr << Version::tag() << " " << Version::version() << " (built " << Version::compileTime() << ")" << std::endl;

  Core::SSLManager::init();
  if (!Core::SSLManager::setTLSGroups(cfg.tlsgroups)) {
    std::cerr << "Error: invalid TLS_GROUPS value '" << cfg.tlsgroups << "'. Exiting." << std::endl;
    return 1;
  }
  if (!loadCertKeyPair(cfg.cert, cfg.key, "TLS") ||
      !loadCertKeyPair(cfg.mldsacert, cfg.mldsakey, "ML-DSA") ||
      !loadCertKeyPair(cfg.slhdsacert, cfg.slhdsakey, "SLH-DSA")) {
    return 1;
  }
  if (!cfg.cert.empty()) {
    OPENSSL_cleanse(&cfg.cert[0], cfg.cert.size());
  }
  if (!cfg.key.empty()) {
    OPENSSL_cleanse(&cfg.key[0], cfg.key.size());
  }
  if (!cfg.mldsacert.empty()) {
    OPENSSL_cleanse(&cfg.mldsacert[0], cfg.mldsacert.size());
  }
  if (!cfg.mldsakey.empty()) {
    OPENSSL_cleanse(&cfg.mldsakey[0], cfg.mldsakey.size());
  }
  if (!cfg.slhdsacert.empty()) {
    OPENSSL_cleanse(&cfg.slhdsacert[0], cfg.slhdsacert.size());
  }
  if (!cfg.slhdsakey.empty()) {
    OPENSSL_cleanse(&cfg.slhdsakey[0], cfg.slhdsakey.size());
  }

  if (daemon) {
    daemonize();
  }
  else {
    global->setVerbose(true);
    global->log("Starting in verbose foreground mode. Use -d to start in daemon mode.");
    global->log("Listening for incoming connections on port " + std::to_string(cfg.listenport));
    std::string idnt = cfg.noidnt ? "disabled" : "enabled";
    global->log("IDNT sending is " + idnt);
    std::string traffic = cfg.traffic ? "enabled" : "disabled";
    global->log("Traffic bouncing is " + traffic);
    if (cfg.traffic && cfg.nat) {
      std::string natip = cfg.nat ? "enabled" : "disabled";
      global->log("External NAT IP rewrite is " + natip);
    }
  }
  Core::WorkManager* wm = new Core::WorkManager();
  Core::TickPoke* tp = new Core::TickPoke(*wm);
  Core::IOManager* iom = new Core::IOManager(*wm, *tp);
  if (cfg.bind) {
    std::list<std::pair<std::string, std::string>> ifs = iom->listInterfaces();
    bool isif = false;
    for (const std::pair<std::string, std::string>& interface : ifs) {
      if (cfg.ipif == interface.first) {
        isif = true;
        break;
      }
    }
    if (isif) {
      iom->setBindInterface(cfg.ipif);
    }
    else {
      std::list<Address> addrs = parseAddresses(cfg.ipif);
      for (const Address& addr : addrs) {
        iom->setBindAddress(addr.addrfam, addr.host);
      }
    }
  }
  global->linkComponents(wm, iom, tp);

  std::shared_ptr<ListenPortManager> lpm = std::make_shared<ListenPortManager>(cfg.pasvportfirst, cfg.pasvportlast);
  global->linkComponents(lpm);
  std::shared_ptr<Bnc> bnc = std::make_shared<Bnc>(cfg.listenport, cfg.siteaddrs, cfg.ident, cfg.noidnt, cfg.traffic, cfg.nat, cfg.natips, cfg.pasvportfirst, cfg.pasvportlast);
  wm->init("cbbncd");
  iom->init("cbbncd");
  tp->tickerLoop();
}
