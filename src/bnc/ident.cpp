#include "ident.h"

#include <algorithm>

#include "../core/iomanager.h"
#include "../core/tickpoke.h"

#include "../globalcontext.h"
#include "../util.h"

#include "bncsession.h"

#include <openssl/crypto.h>

namespace {

std::string escapeForLog(const std::string& in) {
  std::string out;
  out.reserve(in.size());
  for (unsigned char c : in) {
    if (c >= 0x20 && c != 0x7f) {
      out += static_cast<char>(c);
    }
    else {
      out += '?';
    }
  }
  return out;
}

}

Ident::Ident(BncSession* bncsession) : bncsession(bncsession), active(false) {
}

void Ident::activate(const std::string& sessiontag, Core::AddressFamily sourceaddrfam, const std::string& sourcehost, int sourceport, int targetport) {
  this->sourceport = sourceport;
  this->targetport = targetport;
  this->sessiontag = sessiontag;
  active = true;
  bool resolving;
  sockid = global->getIOManager()->registerTCPClientSocket(this, sourcehost, 113, resolving, sourceaddrfam);
  global->log("[" + sessiontag + "] Connecting to client ident server " + util::ipFormat(sourceaddrfam, sourcehost) + ":113");
  global->getTickPoke()->startPoke(this, "Ident", 3000, sockid);
}

void Ident::FDConnected(int sockid) {
  std::string identrequest = std::to_string(sourceport) + ", " + std::to_string(targetport);
  global->log("[" + sessiontag + "] Ident connection established. Sending ident request: " + identrequest);
  global->getIOManager()->sendData(sockid, identrequest + "\r\n");
}

void Ident::FDData(int sockid, char* buf, unsigned int buflen) {
  std::string identstr(buf, buflen);
  size_t lineend = identstr.find_first_of("\r\n");
  if (lineend != std::string::npos) {
    identstr.resize(lineend);
  }
  std::string logstr = escapeForLog(identstr);
  if (identstr.find("USERID") != std::string::npos) {
    size_t pos = identstr.rfind(":");
    if (pos != std::string::npos) {
      while (++pos < identstr.length() && identstr[pos] == ' ');
      std::string user = identstr.substr(pos);
      user.erase(std::remove_if(user.begin(), user.end(), [](char c) {
        return c == '\r' || c == '\n' || c == '\0';
      }), user.end());
      size_t start = user.find_first_not_of(" \t");
      if (start == std::string::npos) {
        user = "*";
      } else {
        user = user.substr(start, user.find_last_not_of(" \t") - start + 1);
      }
      global->log("[" + sessiontag + "] Received ident response: " + logstr);
      bncsession->ident(user);
      OPENSSL_cleanse(&user[0], user.size());
    }
    else {
      global->log("[" + sessiontag + "] Received malformatted ident response: " + logstr);
      noIdent();
    }
  }
  else {
    global->log("[" + sessiontag + "] Received unknown ident response: " + logstr);
    noIdent();
  }
  OPENSSL_cleanse(&logstr[0], logstr.size());
  OPENSSL_cleanse(&identstr[0], identstr.size());
  global->getIOManager()->closeSocket(sockid);
  deactivate();
}

void Ident::FDDisconnected(int sockid, Core::DisconnectType reason, const std::string& details) {
  if (active) {
    global->log("[" + sessiontag + "] Client ident server closed the connection unexpectedly.");
    noIdent();
    deactivate();
  }
}

void Ident::FDFail(int sockid, const std::string& err) {
  if (active) {
    global->log("[" + sessiontag + "] Client ident server connection failed: " + err);
    noIdent();
    deactivate();
  }
}

void Ident::tick(int sockid) {
  if (active && sockid == this->sockid) {
    global->log("[" + sessiontag + "] Ident request timed out.");
    noIdent();
  }
  deactivate();
}

void Ident::deactivate() {
  active = false;
  global->getTickPoke()->stopPoke(this, sockid);
}

void Ident::noIdent() {
  bncsession->ident("*");
}

void Ident::close() {
  deactivate();
  global->getIOManager()->closeSocket(sockid);
}
