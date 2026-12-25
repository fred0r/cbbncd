-include Makefile.inc

SHELL := /bin/sh

CRYPTTOOL = crypttool

LINK = src/core/libcore.a -lssl -lpthread -lcrypto

all: application

application: core $(CRYPTTOOL)
# This mess is unreadable. I really really wanted to put the config in the Makefile. I'm sorry.
	$(eval LASTPORT := $(shell cat .last 2>/dev/null|grep 'port='|cut -d '=' -f 2))
	$(eval LASTPORT := $(shell if [ -n "$(LASTPORT)" ]; then echo $(LASTPORT); else echo "65432"; fi))
	$(eval USEPORT := $(shell if [ -z "$(PORT)" ] && [ -z "$(DATA)" ]; then echo $$(read -p "Listen port [$(LASTPORT)]: " REPLY; if [ -n "$$REPLY" ]; then echo $$REPLY; else echo $(LASTPORT); fi); else echo $(PORT); fi))
	$(eval LASTHOST := $(shell cat .last 2>/dev/null|grep 'host='|cut -d '=' -f 2))
	$(eval LASTHOST := $(shell if [ -n "$(LASTHOST)" ]; then echo $(LASTHOST); else echo "ftp.example.com:21"; fi))
	$(eval USEHOST := $(shell if [ -z "$(HOST)" ] && [ -z "$(DATA)" ]; then echo $$(read -p "Target host [$(LASTHOST)]: " REPLY; if [ -n "$$REPLY" ]; then echo $$REPLY; else echo $(LASTHOST); fi); else echo $(HOST); fi))
	$(eval LASTIDENT := $(shell cat .last 2>/dev/null|grep 'ident='|cut -d '=' -f 2))
	$(eval LASTIDENT := $(shell if [ -z "$(LASTIDENT)" ] || [ "$(LASTIDENT)" != "false" ]; then echo "true"; else echo "false"; fi))
	$(eval USEIDENT := $(shell if [ -z "$(IDENT)" ] && [ -z "$(DATA)" ]; then echo $$(read -p "Ident lookup [$(shell if [ $(LASTIDENT) = "false" ]; then echo "n"; else echo "y"; fi)]: " REPLY; if [ -n "$$REPLY" ]; then if [ "$$REPLY" != "n" ]; then echo "true"; else echo "false"; fi; else echo "$(LASTIDENT)"; fi); else echo $(IDENT); fi))
	$(eval LASTNOIDNT := $(shell cat .last 2>/dev/null|grep 'noidnt='|cut -d '=' -f 2))
	$(eval LASTNOIDNT := $(shell if [ -z "$(LASTNOIDNT)" ] || [ "$(LASTNOIDNT)" != "true" ]; then echo "false"; else echo "true"; fi))
	$(eval USENOIDNT := $(shell if [ "$(USEIDENT)" = "false" ]; then if [ -z "$(NOIDNT)" ] && [ -z "$(DATA)" ]; then echo $$(read -p "Disable IDNT completely [$(shell if [ $(LASTNOIDNT) = "false" ]; then echo "n"; else echo "y"; fi)]: " REPLY; if [ -n "$$REPLY" ]; then if [ "$$REPLY" != "y" ]; then echo "false"; else echo "true"; fi; else echo $(LASTNOIDNT); fi); else echo $(NOIDNT); fi; else echo "false"; fi))
	$(eval LASTBIND := $(shell cat .last 2>/dev/null|grep 'bind='|cut -d '=' -f 2))
	$(eval LASTBIND := $(shell if [ -z "$(LASTBIND)" ] || [ "$(LASTBIND)" != "true" ]; then echo "false"; else echo "true"; fi))
	$(eval USEBIND := $(shell if [ -z "$(BIND)" ] && [ -z "$(DATA)" ]; then echo $$(read -p "Bind to specific IPs or interface [$(shell if [ $(LASTBIND) = "false" ]; then echo "n"; else echo "y"; fi)]: " REPLY; if [ -n "$$REPLY" ]; then if [ "$$REPLY" != "n" ]; then echo "true"; else echo "false"; fi; else echo "$(LASTBIND)"; fi); else echo $(BIND); fi))
	$(eval LASTIPIF := $(shell cat .last 2>/dev/null|grep 'ipif='|cut -d '=' -f 2))
	$(eval LASTIPIF := $(shell if [ -n "$(LASTIPIF)" ]; then echo $(LASTIPIF); else echo "0.0.0.0"; fi))
	$(eval USEIPIF := $(shell if [ "$(USEBIND)" = "true" ]; then if [ -z "$(IPIF)" ] && [ -z "$(DATA)" ]; then echo $$(read -p "IPs or network interface [$(LASTIPIF)]: " REPLY; if [ -n "$$REPLY" ]; then echo $$REPLY; else echo $(LASTIPIF); fi); else echo $(IPIF); fi; else echo $(LASTIPIF); fi))
	$(eval LASTTRAFFIC := $(shell cat .last 2>/dev/null|grep 'traffic='|cut -d '=' -f 2))
	$(eval LASTTRAFFIC := $(shell if [ -z "$(LASTTRAFFIC)" ] || [ "$(LASTTRAFFIC)" != "true" ]; then echo "false"; else echo "true"; fi))
	$(eval USETRAFFIC := $(shell if [ -z "$(TRAFFIC)" ] && [ -z "$(DATA)" ]; then echo $$(read -p "Bounce traffic [$(shell if [ $(LASTTRAFFIC) = "false" ]; then echo "n"; else echo "y"; fi)]: " REPLY; if [ -n "$$REPLY" ]; then if [ "$$REPLY" != "n" ]; then echo "true"; else echo "false"; fi; else echo "$(LASTTRAFFIC)"; fi); else echo $(TRAFFIC); fi))
	$(eval LASTNAT := $(shell cat .last 2>/dev/null|grep 'nat='|cut -d '=' -f 2))
	$(eval LASTNAT := $(shell if [ -z "$(LASTNAT)" ] || [ "$(LASTNAT)" != "true" ]; then echo "false"; else echo "true"; fi))
	$(eval USENAT := $(shell if [ "$(USETRAFFIC)" = "true" ]; then if [ -z "$(NAT)" ] && [ -z "$(DATA)" ]; then echo $$(read -p "Use external NAT IP (is the BNC behind NAT?) [$(shell if [ $(LASTNAT) = "false" ]; then echo "n"; else echo "y"; fi)]: " REPLY; if [ -n "$$REPLY" ]; then if [ "$$REPLY" != "n" ]; then echo "true"; else echo "false"; fi; else echo "$(LASTNAT)"; fi); else echo $(NAT); fi; else echo $(LASTNAT); fi))
	$(eval LASTNATIP := $(shell cat .last 2>/dev/null|grep 'natip='|cut -d '=' -f 2))
	$(eval LASTNATIP := $(shell if [ -n "$(LASTNATIP)" ]; then echo $(LASTNATIP); else echo "0.0.0.0"; fi))
	$(eval USENATIP := $(shell if [ "$(USENAT)" = "true" ]; then if [ -z "$(NATIP)" ] && [ -z "$(DATA)" ]; then echo $$(read -p "External NAT IP [$(LASTNATIP)]: " REPLY; if [ -n "$$REPLY" ]; then echo $$REPLY; else echo $(LASTNATIP); fi); else echo $(NATIP); fi; else echo $(LASTNATIP); fi))
	$(eval LASTPASVPORTRANGE := $(shell cat .last 2>/dev/null|grep 'pasvportrange='|cut -d '=' -f 2))
	$(eval LASTPASVPORTRANGE := $(shell if [ -n "$(LASTPASVPORTRANGE)" ]; then echo $(LASTPASVPORTRANGE); else echo "50000-50100"; fi))
	$(eval USEPASVPORTRANGE := $(shell if [ "$(USETRAFFIC)" = "true" ]; then if [ -z "$(PASVPORTRANGE)" ] && [ -z "$(DATA)" ]; then echo $$(read -p "Passive port range [$(LASTPASVPORTRANGE)]: " REPLY; if [ -n "$$REPLY" ]; then echo $$REPLY; else echo $(LASTPASVPORTRANGE); fi); else echo $(PASVPORTRANGE); fi; else echo $(LASTPASVPORTRANGE); fi))
	$(eval LASTAUTOGENCERT := $(shell cat .last 2>/dev/null|grep 'autogencert='|cut -d '=' -f 2))
	$(eval LASTAUTOGENCERT := $(shell if [ -z "$(LASTAUTOGENCERT)" ] || [ "$(LASTAUTOGENCERT)" != "false" ]; then echo "true"; else echo "false"; fi))
	$(eval USEAUTOGENCERT := $(shell if [ "$(USETRAFFIC)" = "true" ] && ([ -z "$(AUTOGENCERT)" ] && [ -z "$(DATA)" ]); then echo $$(read -p "Auto-generate private key and certificate [$(shell if [ $(LASTAUTOGENCERT) = "false" ]; then echo "n"; else echo "y"; fi)]: " REPLY; if [ -n "$$REPLY" ]; then if [ "$$REPLY" != "n" ]; then echo "true"; else echo "false"; fi; else echo "$(LASTAUTOGENCERT)"; fi); else echo $(AUTOGENCERT); fi))
	$(eval LASTCERTFILE := $(shell cat .last 2>/dev/null|grep 'certfile='|cut -d '=' -f 2))
	$(eval LASTCERTFILE := $(shell if [ -n "$(LASTCERTFILE)" ]; then echo $(LASTCERTFILE); else echo ""; fi))
	$(eval USECERTFILE := $(shell if [ "$(USETRAFFIC)" = "true" ] && [ "$(USEAUTOGENCERT)" = "false" ]; then if [ -z "$(CERTFILE)" ] && [ -z "$(DATA)" ]; then echo $$(read -p "Certificate file [$(LASTCERTFILE)]: " REPLY; if [ -n "$$REPLY" ]; then echo $$REPLY; else echo $(LASTCERTFILE); fi); else echo $(CERTFILE); fi; else echo $(LASTCERTFILE); fi))
	$(eval GENKEY := $(shell if [ "$(USETRAFFIC)" = "true" ] && ([ "$(USEAUTOGENCERT)" = "true" ] || [ -z "$(USECERTFILE)" ]); then openssl ecparam -outform der -name prime256v1 -genkey | openssl base64 -A; else echo ""; fi))
	$(eval GENCERT := $(shell if [ -n "$(GENKEY)" ]; then echo $(GENKEY) | openssl base64 -d | openssl req -new -key /dev/stdin -keyform der -x509 -nodes -days 365 -outform der -subj '/CN=AQ/' | openssl base64 -A; else echo -n ""; fi))
	$(eval USECERT := $(shell if [ "$(USEAUTOGENCERT)" = "false" ]; then openssl x509 -in $(USECERTFILE) -outform der | openssl base64 -A; else echo $(GENCERT); fi))
	$(eval USEKEY := $(shell if [ "$(USEAUTOGENCERT)" = "false" ] && [ -n "$(USECERTFILE)" ]; then openssl pkey -in $(USECERTFILE) -outform der 2>/dev/null | openssl base64 -A; fi))
	$(eval LASTKEYFILE := $(shell cat .last 2>/dev/null|grep 'keyfile='|cut -d '=' -f 2))
	$(eval LASTKEYFILE := $(shell if [ -n "$(LASTKEYFILE)" ]; then echo $(LASTKEYFILE); else echo ""; fi))
	$(eval USEKEYFILE := $(shell if [ "$(USETRAFFIC)" = "true" ] && [ "$(USEAUTOGENCERT)" = "false" ] && [ -n "$(USECERTFILE)" ] && [ -z $(USEKEY) ]; then if [ -z "$(KEYFILE)" ] && [ -z "$(DATA)" ]; then echo $$(read -p "Private key file [$(LASTKEYFILE)]: " REPLY; if [ -n "$$REPLY" ]; then echo $$REPLY; else echo $(LASTKEYFILE); fi); else echo $(KEYFILE); fi; else echo ""; fi))
	$(eval USEKEY := $(shell if [ -z "$(USEKEY)" ] && [ -n "$(USEKEYFILE)" ]; then openssl pkey -in $(USEKEYFILE) -outform der | openssl base64 -A; else echo $(USEKEY); fi))
	$(eval USEKEY := $(shell if [ -z "$(USEKEY)" ] && [ -n "$(GENKEY)" ]; then echo $(GENKEY); else echo $(USEKEY); fi))
	@if [ -n "$(TLS_GROUPS)" ] && [ -n "$(CURVES_LIST)" ]; then echo "ERROR: Configure only one of TLS_GROUPS or CURVES_LIST."; exit 1; fi
	@if [ "$(USETRAFFIC)" = "true" ] && [ -z "$(USEKEY)" ]; then echo -e "ERROR: No private key found."; exit 1; fi
	@if [ -n "$(MLDSA_KEY_FILE)" ] && [ -z "$(MLDSA_CERT_FILE)" ]; then echo "ERROR: MLDSA_KEY_FILE requires MLDSA_CERT_FILE."; exit 1; fi
	@if [ -n "$(SLHDSA_KEY_FILE)" ] && [ -z "$(SLHDSA_CERT_FILE)" ]; then echo "ERROR: SLHDSA_KEY_FILE requires SLHDSA_CERT_FILE."; exit 1; fi
	$(eval USEMLDSA_CERT := $(shell if [ -n "$(MLDSA_CERT_FILE)" ]; then openssl x509 -in "$(MLDSA_CERT_FILE)" -outform der 2>/dev/null | openssl base64 -A; else echo ""; fi))
	$(eval USEMLDSA_KEY := $(shell if [ -n "$(MLDSA_CERT_FILE)" ]; then openssl pkey -in "$(if $(MLDSA_KEY_FILE),$(MLDSA_KEY_FILE),$(MLDSA_CERT_FILE))" -outform der 2>/dev/null | openssl base64 -A; else echo ""; fi))
	$(eval USHSLHDSA_CERT := $(shell if [ -n "$(SLHDSA_CERT_FILE)" ]; then openssl x509 -in "$(SLHDSA_CERT_FILE)" -outform der 2>/dev/null | openssl base64 -A; else echo ""; fi))
	$(eval USHSLHDSA_KEY := $(shell if [ -n "$(SLHDSA_CERT_FILE)" ]; then openssl pkey -in "$(if $(SLHDSA_KEY_FILE),$(SLHDSA_KEY_FILE),$(SLHDSA_CERT_FILE))" -outform der 2>/dev/null | openssl base64 -A; else echo ""; fi))
	@if [ -n "$(MLDSA_CERT_FILE)" ] && { [ -z "$(USEMLDSA_CERT)" ] || [ -z "$(USEMLDSA_KEY)" ]; }; then echo "ERROR: Failed to read ML-DSA certificate/key: $(MLDSA_CERT_FILE)"; exit 1; fi
	@if [ -n "$(SLHDSA_CERT_FILE)" ] && { [ -z "$(USHSLHDSA_CERT)" ] || [ -z "$(USHSLHDSA_KEY)" ]; }; then echo "ERROR: Failed to read SLH-DSA certificate/key: $(SLHDSA_CERT_FILE)"; exit 1; fi
	$(eval ENCRYPT := $(shell if ( [ "$(USETRAFFIC)" = "false" ] || [ -n "$(USEKEY)" ]) && [ -z "$(DATA)" ] && ( [ -z "$(PORT)" ] || [ -z "$(HOST)" ] || [ -z "$(IDENT)" ] || [ -z "$(IPIF)" ] || [ -z "$(TRAFFIC)" ]); then echo $$(read -p "Encrypt data [y]: " REPLY; if [ -z "$$REPLY" ] || [ "$$REPLY" != "n" ]; then echo "1"; else echo ""; fi); fi))
	$(eval LASTDATA := port=$(USEPORT);host=$(USEHOST);ident=$(USEIDENT);noidnt=$(USENOIDNT);bind=$(USEBIND);ipif=$(USEIPIF);traffic=$(USETRAFFIC);nat=$(USENAT);natip=$(USENATIP);pasvportrange=$(USEPASVPORTRANGE);autogencert=$(USEAUTOGENCERT);certfile=$(USECERTFILE);keyfile=$(USEKEYFILE))
	$(eval AGGDATA := port=$(USEPORT);host=$(USEHOST);ident=$(USEIDENT);noidnt=$(USENOIDNT);bind=$(USEBIND);ipif=$(USEIPIF);traffic=$(USETRAFFIC);nat=$(USENAT);natip=$(USENATIP);pasvportrange=$(USEPASVPORTRANGE);cert=$(USECERT);key=$(USEKEY);tlsgroups=$(if $(TLS_GROUPS),$(TLS_GROUPS),$(CURVES_LIST));mldsacert=$(USEMLDSA_CERT);mldsakey=$(USEMLDSA_KEY);slhdsacert=$(USHSLHDSA_CERT);slhdsakey=$(USHSLHDSA_KEY))
	$(eval ENCDATA := $(shell if [ -n "$(ENCRYPT)" ]; then echo -n "$(AGGDATA)" | ./$(CRYPTTOOL); fi))
	@rm -f .last
	@if [ -z "$(DATA)" ] && ( [ -z "$(ENCRYPT)" ] || [ -z "$(ENCDATA)" ] ); then echo "$(LASTDATA)" | sed s/\;/\\n/g > .last; fi
	@if [ -n "$(ENCRYPT)" ] && [ -z "$(ENCDATA)" ]; then echo -e "ERROR: Encryption failed. Aborting."; exit 1; fi
	$(eval DATA := $(shell if [ -z "$(DATA)" ]; then echo $$(if [ -n "$(ENCDATA)" ]; then echo $(ENCDATA); else echo "$(AGGDATA)"; fi); fi))
	$(CXX) $(ALLFLAGS) -o cbbncd -DBNCDATA="\"$(DATA)\"" -DVERSION=$(VERSION) -DBUILDTIME=$(DATE) -DBOXTAG=$(BOXTAG) $(wildcard src/*.cpp src/bnc/*.cpp src/ftp/*.cpp) $(LINK)

$(CRYPTTOOL): tools/crypttool.cpp src/crypto.cpp src/crypto.h src/core/types.h
	$(CXX) $(ALLFLAGS) -Isrc -o $(CRYPTTOOL) tools/crypttool.cpp src/crypto.cpp -lcrypto

core:
	@+$(MAKE) -C src/core

clean:
	@+$(MAKE) -C src/core clean
	rm -f .last cbbncd $(CRYPTTOOL)
