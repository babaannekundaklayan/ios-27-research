THEOS ?= /opt/theos
LDID ?= $(shell which ldid)
TARGET := iphone:clang:latest:16.0
ARCHS := arm64

include $(THEOS)/makefiles/common.mk

APPLICATION_NAME := SecResearchLab
SecResearchLab_FILES := \
	Sources/App/SecResearchLabApp.swift \
	Sources/App/RootTabView.swift \
	Sources/App/Console.swift \
	Sources/F1OOB/f1oob_runner.m \
	Sources/GPUSubmit/runners.m \
	Sources/GPUSubmit/logger.m \
	Sources/WorseQuery/worse_query.m \
	Sources/WorseQuery/pathleak.m

SecResearchLab_RESOURCE_FILES := Info.plist
SecResearchLab_FRAMEWORKS := UIKit Foundation SwiftUI IOKit IOSurface Metal
SecResearchLab_CFLAGS := -fobjc-arc -O2 -Wall -Wno-unused-variable -Wno-unused-function -ISources/App -ISources/F1OOB -ISources/GPUSubmit -ISources/WorseQuery
SecResearchLab_SWIFTFLAGS := -import-objc-header Sources/App/SecResearchLab-Bridging-Header.h
SecResearchLab_LDFLAGS := -Wl,-platform_version,ios,16.0,16.0
SecResearchLab_CODESIGN_FLAGS := -Sentitlements.plist

include $(THEOS)/makefiles/application.mk

.PHONY: ipa
ipa: all
	mkdir -p .theos/ipa/Payload
	rm -rf .theos/ipa/Payload/SecResearchLab.app
	cp -a .theos/obj/debug/SecResearchLab.app .theos/ipa/Payload/
	$(LDID) -Sentitlements.plist .theos/ipa/Payload/SecResearchLab.app/SecResearchLab
	cd .theos/ipa && rm -f ../../SecResearchLab.ipa && zip -qry ../../SecResearchLab.ipa Payload
