#ifdef WINDOWS

#include "selftest_local.h"
#include "../logging/logging.h"
#include "../driver/drv_deviceclock.h"
#if LINUX
#include <unistd.h>
#endif

#if ENABLE_SYSLOG

#define SYSLOG_TEST_PORT 55514

static void Test_Syslog_CloseSocket(int s) {
#if LINUX
	close(s);
#else
	closesocket(s);
#endif
}

// Receive datagrams until one contains `needle`, copy it to `out`.
static bool Test_Syslog_Receive(int s, const char* needle, char* out, int outSize) {
	int tries, len;
	for (tries = 0; tries < 500; tries++) {
		fd_set readfds;
		struct timeval tv = { 0, 0 };
		LOG_RunSyslog();
		FD_ZERO(&readfds);
		FD_SET(s, &readfds);
		while (select(s + 1, &readfds, NULL, NULL, &tv) > 0) {
			len = recv(s, out, outSize - 1, 0);
			if (len <= 0) {
				break;
			}
			out[len] = 0;
			if (strstr(out, needle)) {
				return true;
			}
			FD_ZERO(&readfds);
			FD_SET(s, &readfds);
		}
	}
	return false;
}

void Test_Syslog() {
	struct sockaddr_in addr;
	char packet[512];
	int s;

	SIM_ClearOBK(0);

	// off by default
	SELFTEST_ASSERT_STRING(LOG_GetSyslogHost(), "");

	// bad arguments keep it off
	SELFTEST_ASSERT(CMD_ExecuteCommand("syslogHost 999.1.2.3", 0) != CMD_RES_OK);
	SELFTEST_ASSERT(CMD_ExecuteCommand("syslogHost 127.0.0.1:0", 0) != CMD_RES_OK);
	SELFTEST_ASSERT(CMD_ExecuteCommand("syslogHost 127.0.0.1:70000", 0) != CMD_RES_OK);
	SELFTEST_ASSERT_STRING(LOG_GetSyslogHost(), "");

	// receiver on localhost
	s = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
	SELFTEST_ASSERT(s >= 0);
	memset(&addr, 0, sizeof(addr));
	addr.sin_family = AF_INET;
	addr.sin_addr.s_addr = inet_addr("127.0.0.1");
	addr.sin_port = htons(SYSLOG_TEST_PORT);
	SELFTEST_ASSERT(bind(s, (struct sockaddr*)&addr, sizeof(addr)) == 0);

	SELFTEST_ASSERT(CMD_ExecuteCommand("syslogHost 127.0.0.1:55514 3164", 0) == CMD_RES_OK);
	SELFTEST_ASSERT_STRING(LOG_GetSyslogHost(), "127.0.0.1");
	SELFTEST_ASSERT_INTEGER(LOG_GetSyslogPort(), SYSLOG_TEST_PORT);

	// warning -> local0.warning = 16 * 8 + 4 = 132, level prefix stripped
	ADDLOG_WARN(LOG_FEATURE_MAIN, "syslog selftest %i", 42);
	SELFTEST_ASSERT(Test_Syslog_Receive(s, "syslog selftest 42", packet, sizeof(packet)));
	SELFTEST_ASSERT(!strncmp(packet, "<132>", 5));
	SELFTEST_ASSERT(strstr(packet, " OpenBK: MAIN:syslog selftest 42") != 0);
	SELFTEST_ASSERT(strstr(packet, "Warn:") == 0);
	SELFTEST_ASSERT(strchr(packet, '\r') == 0 && strchr(packet, '\n') == 0);

	// error -> 16 * 8 + 3 = 131
	ADDLOG_ERROR(LOG_FEATURE_CMD, "syslog selftest error");
	SELFTEST_ASSERT(Test_Syslog_Receive(s, "syslog selftest error", packet, sizeof(packet)));
	SELFTEST_ASSERT(!strncmp(packet, "<131>", 5));

	// filtered by loglevel like the TCP log
	CMD_ExecuteCommand("loglevel 2", 0);
	ADDLOG_INFO(LOG_FEATURE_MAIN, "syslog selftest hidden");
	ADDLOG_WARN(LOG_FEATURE_MAIN, "syslog selftest visible");
	SELFTEST_ASSERT(Test_Syslog_Receive(s, "syslog selftest visible", packet, sizeof(packet)));
	CMD_ExecuteCommand("loglevel 3", 0);

	// a long line is split, not lost
	ADDLOG_INFO(LOG_FEATURE_MAIN, "syslog long %0300i end", 7);
	SELFTEST_ASSERT(Test_Syslog_Receive(s, "7 end", packet, sizeof(packet)));

	// with a synced clock, RFC 3164 timestamp and hostname follow the PRI
	TIME_setDeviceTimeOffset(0);
	TIME_setDeviceTime(1765144245); // 2025-12-07 21:50:45 UTC
	ADDLOG_INFO(LOG_FEATURE_MAIN, "syslog selftest time");
	SELFTEST_ASSERT(Test_Syslog_Receive(s, "syslog selftest time", packet, sizeof(packet)));
	SELFTEST_ASSERT(!strncmp(packet, "<134>Dec  7 21:5", 16));
	SELFTEST_ASSERT(strstr(packet, " OpenBK: MAIN:syslog selftest time") != 0);

	// RFC 5424 with time and zone offset
	SELFTEST_ASSERT(CMD_ExecuteCommand("syslogHost 127.0.0.1:55514 5000", 0) != CMD_RES_OK);
	SELFTEST_ASSERT(CMD_ExecuteCommand("syslogHost 127.0.0.1:55514 5424", 0) == CMD_RES_OK);
	TIME_setDeviceTimeOffset(3600);
	ADDLOG_INFO(LOG_FEATURE_MAIN, "syslog selftest 5424");
	SELFTEST_ASSERT(Test_Syslog_Receive(s, "syslog selftest 5424", packet, sizeof(packet)));
	SELFTEST_ASSERT(!strncmp(packet, "<134>1 2025-12-07T22:5", 22));
	SELFTEST_ASSERT(strstr(packet, "+01:00 ") != 0);
	SELFTEST_ASSERT(strstr(packet, " OpenBK - - - MAIN:syslog selftest 5424") != 0);
	TIME_setDeviceTimeOffset(0);
	TIME_setDeviceTime((uint32_t)g_secondsElapsed); // back to unsynced
	ADDLOG_INFO(LOG_FEATURE_MAIN, "syslog selftest 5424 nil");
	SELFTEST_ASSERT(Test_Syslog_Receive(s, "syslog selftest 5424 nil", packet, sizeof(packet)));
	SELFTEST_ASSERT(!strncmp(packet, "<134>1 - ", 9));
	// default format is RFC 5424
	SELFTEST_ASSERT(CMD_ExecuteCommand("syslogHost 127.0.0.1:55514", 0) == CMD_RES_OK);
	ADDLOG_INFO(LOG_FEATURE_MAIN, "syslog selftest default");
	SELFTEST_ASSERT(Test_Syslog_Receive(s, "syslog selftest default", packet, sizeof(packet)));
	SELFTEST_ASSERT(!strncmp(packet, "<134>1 - ", 9));

	// Status 0 shows the real host and port
	SIM_ClearAndPrepareForMQTTTesting("miscDevice", "bekens");
	SIM_SendFakeMQTTAndRunSimFrame_CMND("STATUS", "0");
	SELFTEST_ASSERT_HAS_MQTT_JSON_SENT("stat/miscDevice/STATUS", false);
	SELFTEST_ASSERT_JSON_VALUE_STRING("StatusLOG", "LogHost", "127.0.0.1");
	SELFTEST_ASSERT_JSON_VALUE_INTEGER("StatusLOG", "LogPort", SYSLOG_TEST_PORT);
	SIM_ClearMQTTHistory();

	SELFTEST_ASSERT(CMD_ExecuteCommand("syslogHost off", 0) == CMD_RES_OK);
	SELFTEST_ASSERT_STRING(LOG_GetSyslogHost(), "");

	Test_Syslog_CloseSocket(s);
}

#else

void Test_Syslog() {
}

#endif // ENABLE_SYSLOG

#endif // WINDOWS
