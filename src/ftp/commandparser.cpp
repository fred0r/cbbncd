#include "commandparser.h"

#include <cstring>
#include <locale>
#include <openssl/crypto.h>

#define DATA_BUF_SIZE 256
#define MAX_DATA_BUF_SIZE 4096

FTPCommandParser::FTPCommandParser() : databuflen(DATA_BUF_SIZE),
  databuf(static_cast<char*>(malloc(databuflen))), databufpos(0),
  complete(false)
{

}

FTPCommandParser::~FTPCommandParser() {
  OPENSSL_cleanse(databuf, databufpos);
  free(databuf);
}

bool FTPCommandParser::parse(const char* newdata, unsigned int newdatalen) {
  if (databufpos + newdatalen > MAX_DATA_BUF_SIZE) {
    return false;
  }
  if (databufpos + newdatalen > databuflen) {
    while (databufpos + newdatalen > databuflen) {
      databuflen *= 2;
    }
    if (databuflen > MAX_DATA_BUF_SIZE) {
      databuflen = MAX_DATA_BUF_SIZE;
    }
    char* newdatabuf = static_cast<char*>(malloc(databuflen));
    memcpy(newdatabuf, databuf, databufpos);
    OPENSSL_cleanse(databuf, databufpos);
    free(databuf);
    databuf = newdatabuf;
  }
  memcpy(databuf + databufpos, newdata, newdatalen);
  databufpos += newdatalen;
  if (databufpos > 0 && databuf[databufpos - 1] == '\n') {
    complete = true;
  }
  return complete;
}

void FTPCommandParser::reset() {
  OPENSSL_cleanse(databuf, databufpos);
  databufpos = 0;
  complete = false;
}

bool FTPCommandParser::getCommandComplete() const {
  return complete;
}

char* FTPCommandParser::getCommandData() const {
  return databuf;
}

unsigned int FTPCommandParser::getCommandDataLength() const {
  return databufpos;
}

std::string FTPCommandParser::getCommandTrimmedUpper() const {
  std::string command(databuf, databufpos);
  size_t cutafterpos = command.length();
  while (cutafterpos > 0 && (command[cutafterpos - 1] == '\n' || command[cutafterpos - 1] == '\r')) {
    --cutafterpos;
  }
  for (size_t i = 0; i < cutafterpos; ++i) {
    command[i] = static_cast<char>(std::toupper(static_cast<unsigned char>(command[i])));
  }
  return command.substr(0, cutafterpos);
}
