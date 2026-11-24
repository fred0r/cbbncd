#include "responseparser.h"

#include <cstring>
#include <string>
#include <openssl/crypto.h>

#define DATA_BUF_SIZE 2048
#define MAX_DATA_BUF_SIZE 65536

FTPResponseParser::FTPResponseParser() : databuflen(DATA_BUF_SIZE),
  databuf(static_cast<char*>(malloc(databuflen))), databufpos(0),
  databufcode(0), complete(false)
{

}

FTPResponseParser::~FTPResponseParser() {
  OPENSSL_cleanse(databuf, databufpos);
  free(databuf);
}

bool FTPResponseParser::parse(const char* newdata, unsigned int newdatalen) {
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
  bool messagecomplete = false;
  char* loc = 0;
  if (databufpos >= 5 && databuf[databufpos - 1] == '\n') {
    loc = databuf + databufpos - 5;
    while (true) {
      if (isdigit(static_cast<unsigned char>(loc[0])) &&
          isdigit(static_cast<unsigned char>(loc[1])) &&
          isdigit(static_cast<unsigned char>(loc[2]))) {
        if ((loc[3] == ' ' || loc[3] == '\n') && (loc == databuf || loc[-1] == '\n')) {
          messagecomplete = true;
          databufcode = (loc[0] - '0') * 100 + (loc[1] - '0') * 10 + (loc[2] - '0');
          break;
        }
      }
      if (loc == databuf) {
        break;
      }
      --loc;
    }
  }
  if (messagecomplete) {
    if (databufcode == 550) {
      // workaround for a glftpd bug causing an extra row '550 Unable to load your own user file!.' on retr/stor
      char* bufend = databuf + databufpos;
      if (bufend - loc >= 34 && *(loc+4) == 'U' && *(loc+5) == 'n' && *(loc+28) == 'u' && *(loc+33) == 'f') {
        databufpos = 0;
        complete = false;
        return false;
      }
    }
    else {
      complete = true;
    }
  }
  else if (newdatalen == databufpos && newdatalen >= 3 &&
           (!isdigit(static_cast<unsigned char>(databuf[0])) ||
            !isdigit(static_cast<unsigned char>(databuf[1])) ||
            !isdigit(static_cast<unsigned char>(databuf[2]))))
  {
    databufcode = 0;
    return true;
  }
  return messagecomplete;
}

void FTPResponseParser::reset() {
  OPENSSL_cleanse(databuf, databufpos);
  databufpos = 0;
  complete = false;
}

bool FTPResponseParser::getResponseComplete() const {
  return complete;
}

int FTPResponseParser::getResponseCode() const {
  return databufcode;
}

char* FTPResponseParser::getResponseData() const {
  return databuf;
}

unsigned int FTPResponseParser::getResponseDataLength() const {
  return databufpos;
}