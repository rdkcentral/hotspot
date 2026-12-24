/*
* If not stated otherwise in this file or this component's LICENSE file the
* following copyright and licenses apply:
*
* Copyright 2024 RDK Management
*
* Licensed under the Apache License, Version 2.0 (the "License");
* you may not use this file except in compliance with the License.
* You may obtain a copy of the License at
*
* http://www.apache.org/licenses/LICENSE-2.0
*
* Unless required by applicable law or agreed to in writing, software
* distributed under the License is distributed on an "AS IS" BASIS,
* WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
* See the License for the specific language governing permissions and
* limitations under the License.
*/

#include "mock_hotspotApi.h"

using namespace std;

extern HotspotApiMock * g_hotspotApiMock;

extern "C" int ipAddress_version(char* ipAddress) {
    if (!g_hotspotApiMock)
    {
        return -1;
    }
    return g_hotspotApiMock->ipAddress_version(ipAddress);
}

extern "C" void recreate_tunnel() {
    if (!g_hotspotApiMock)
    {
        return;
    }
    return g_hotspotApiMock->recreate_tunnel();
}

extern "C" int PsmGet(const char *param, char *value, int size) {
    if (!g_hotspotApiMock)
    {
        return -1;
    }
    return g_hotspotApiMock->PsmGet(param, value, size);
}

extern "C" int hotspot_wan_failover(bool remote_wan_enabled) {
    if (!g_hotspotApiMock)
    {
        return -1;
    }
    return g_hotspotApiMock->hotspot_wan_failover(remote_wan_enabled);
}

extern "C" bool is_repurposed_2g_vap_active() {
    if (!g_hotspotApiMock)
    {
        return false;
    }
    return g_hotspotApiMock->is_repurposed_2g_vap_active();
}

extern "C" void set_repurposed_2g_vap_status(bool status) {
    if (!g_hotspotApiMock)
    {
        return;
    }
    return g_hotspotApiMock->set_repurposed_2g_vap_status(status);
}

extern "C" int handle_repurposed_2g_vap_status(bool status) {
    if (!g_hotspotApiMock)
    {
        return 0;
    }
    return g_hotspotApiMock->handle_repurposed_2g_vap_status(status);
}