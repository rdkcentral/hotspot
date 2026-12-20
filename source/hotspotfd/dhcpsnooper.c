/************************************************************************************
  If not stated otherwise in this file or this component's Licenses.txt file the
  following copyright and licenses apply:

  Copyright 2018 RDK Management

  Licensed under the Apache License, Version 2.0 (the "License");
  you may not use this file except in compliance with the License.
  You may obtain a copy of the License at

  http://www.apache.org/licenses/LICENSE-2.0

  Unless required by applicable law or agreed to in writing, software
  distributed under the License is distributed on an "AS IS" BASIS,
  WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
  See the License for the specific language governing permissions and
  limitations under the License.
**************************************************************************/
/**********************************************************************
   Copyright [2014] [Cisco Systems, Inc.]
 
   Licensed under the Apache License, Version 2.0 (the "License");
   you may not use this file except in compliance with the License.
   You may obtain a copy of the License at
 
       http://www.apache.org/licenses/LICENSE-2.0
 
   Unless required by applicable law or agreed to in writing, software
   distributed under the License is distributed on an "AS IS" BASIS,
   WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
   See the License for the specific language governing permissions and
   limitations under the License.
**********************************************************************/
/*
 * Copyright (c) 2004-2006 by Internet Systems Consortium, Inc. ("ISC")
 * Copyright (c) 1997-2003 by Internet Software Consortium
 *
 * Permission to use, copy, modify, and distribute this software for any
 * purpose with or without fee is hereby granted, provided that the above
 * copyright notice and this permission notice appear in all copies.
 *
 * THE SOFTWARE IS PROVIDED "AS IS" AND ISC DISCLAIMS ALL WARRANTIES
 * WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF
 * MERCHANTABILITY AND FITNESS.  IN NO EVENT SHALL ISC BE LIABLE FOR
 * ANY SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES
 * WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS, WHETHER IN AN
 * ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT
 * OF OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.
 */

#include "dhcpsnooper.h"
#include "debug.h"
#include "dhcp.h"
#include "ansc_platform.h"
#include <telemetry_busmessage_sender.h>
#include "safec_lib_common.h"
#include "libHotspot.h"
#include <rbus.h>

#define mylist_safe(p, q, h) \
         if ((h)->n == NULL ) { \
                SET_LIST_HEAD((h)); \
         } \
         for (p = (h)->n, q = p->n; p != (h); \
                 p = q, q = p->n)

#define offf(t, m) ((size_t) &((t *)0)->m)

#define cof(p, t, m) ({                      \
         const typeof( ((t *)0)->m ) *__mptr = (p);    \
         (t *)( (char *)__mptr - offf(t, m) );})

#define mylist_entry(p, t, m) \
         cof(p, t, m)


static inline void SET_LIST_HEAD(struct mylist_head *l)
{
        l->n = l;
        l->p = l;
}

static inline void mylist_add(struct mylist_head *nn, struct mylist_head *h)
{   
        h->n->p = nn;
        nn->n = h->n;
        nn->p = h;
        h->n = nn;
}

static inline void mylist_del(struct mylist_head *e)
{

    e->n->p = e->p;
    e->p->n = e->n;

    e->n = 0;
    e->p = 0;
}
static pthread_mutex_t global_stats_mutex = PTHREAD_MUTEX_INITIALIZER;
unsigned int glog_level = kSnoop_LOG_NOISE;
static char gCircuit_id[kSnoop_MaxCircuitLen];
static char gRemote_id[kSnoop_MaxRemoteLen]; 

extern bool gSnoopEnable;
extern bool gSnoopDebugEnabled;
extern bool gSnoopLogEnabled;
extern bool gSnoopCircuitEnabled;
extern bool gSnoopRemoteEnabled;
static int gSnoopDhcpMaxAgentOptionLen = DHCP_MTU_MIN;
static int gSnoopNumCapturedPackets = 0;
extern int gSnoopFirstQueueNumber;
extern int gSnoopNumberOfQueues;

extern int gSnoopNumberOfClients;


extern int gSnoopMaxNumberOfClients;
extern char gSnoopCircuitIDList[kSnoop_MaxCircuitIDs][kSnoop_MaxCircuitLen];
extern char gSnoopSyseventCircuitIDs[kSnoop_MaxCircuitIDs][kSnooper_circuit_id_len];
extern char gSnoopSSIDList[kSnoop_MaxCircuitIDs][kSnoop_MaxCircuitLen];
extern int  gSnoopSSIDListInt[kSnoop_MaxCircuitIDs];
extern char gSnoopSyseventSSIDs[kSnoop_MaxCircuitIDs][kSnooper_circuit_id_len];

static snooper_priv_client_list gSnoop_ClientList;

static int gPriv_data[kSnoop_MaxNumberOfQueues];
extern snooper_statistics_s * gpSnoop_Stats;
static int add_agent_options = 1;	/* If nonzero, add relay agent options. */
static enum agent_relay_mode_t agent_relay_mode = forward_and_replace;

static char g_cHostnameForQueue[kSnoop_MaxCircuitIDs][kSnooper_MaxHostNameLen];
static char g_cInformIpForQueue[kSnoop_MaxCircuitIDs][INET_ADDRSTRLEN];
extern vlanSyncData_s gVlanSyncData[];
extern int gVlanSyncDataSize;
client_node_t *client_list = NULL;
extern rbusHandle_t disassoc_rbus_handle;

#if 0
static void snoop_setDhcpRelayAgentAddAgentOptions(int aao)
{
	agent_relay_mode = aao;
}

static enum agent_relay_mode_t snoop_getDhcpRelayAgentAddAgentOptions( )
{
	return agent_relay_mode;
}

static void snoop_setDhcpRelayAgentMode(enum agent_relay_mode_t mode)
{
	agent_relay_mode = mode;
}

static enum agent_relay_mode_t snoop_getDhcpRelayAgentMode( )
{
	return agent_relay_mode;
}
#endif

int publish_to_onewifi(char *cmdStr)
{
    rbusError_t rc = RBUS_ERROR_SUCCESS;
    rbusValue_t value;
    rbusObject_t data;
    rbusEvent_t event;

    msg_debug("Command string: %s - %s\n", cmdStr, __FUNCTION__);

    if (cmdStr == NULL || strlen(cmdStr) == 0) {
        msg_debug("mac address empty and not sending rbus event to onewifi: %d\n", __LINE__);
        return 0;
    }

    // Initialize RBus value and object
    rbusValue_Init(&value);
    rbusValue_SetString(value, cmdStr);
    rbusObject_Init(&data, NULL);
    rbusObject_SetValue(data, "Device.X_COMCAST-COM_GRE.Hotspot.RejectAssociatedClient", value);

    // Publish event directly to subscribers (OneWifi)
    event.name = "Device.X_COMCAST-COM_GRE.Hotspot.RejectAssociatedClient";
    event.data = data;
    event.type = RBUS_EVENT_GENERAL;

    rc = rbusEvent_Publish(disassoc_rbus_handle, &event);

    // Clean up
    rbusValue_Release(value);
    rbusObject_Release(data);

    if (rc != RBUS_ERROR_SUCCESS) {
        msg_debug("Failed to publish RBus event: error code %d (line %d)\n", rc, __LINE__);
        return 0;
    }

    msg_debug("Successfully published deauth event to OneWifi via RBus\n");
    return 1;
}

dhcp_client_state_t* get_client_state(const char *mac) 
{
    if (mac == NULL || strlen(mac) == 0) {
        msg_debug("get_client_state: Invalid MAC address input\n");
        return NULL;
    }

    client_node_t *cur = client_list;
    while (cur) {
        if (strcmp(cur->mac, mac) == 0)
            return &cur->state;
        cur = cur->next;
    }

    // Not found, create new
    client_node_t *new_node = (client_node_t *)calloc(1, sizeof(client_node_t));
    if (!new_node) {
        msg_debug("get_client_state: Memory allocation failed for MAC %s\n", mac);
        return NULL;
    }
    strncpy(new_node->mac, mac, sizeof(new_node->mac) - 1);
    msg_debug("new_node->mac: %s\n", new_node->mac);
    new_node->mac[sizeof(new_node->mac) - 1] = '\0';
    new_node->next = client_list;
    client_list = new_node;
    return &new_node->state;
}

/* Find the state of a client, and create none. */
static dhcp_client_state_t *find_client_state(const char *mac)
{
    client_node_t *cur;

    for (cur = client_list; cur != NULL; cur = cur->next) {
        if (strcmp(cur->mac, mac) == 0)
            return &cur->state;
    }
    return NULL;
}

/*
 * A client message speaks for the client in its chaddr only when the frame
 * came from that client. NFQUEUE gives the source address of the frame on
 * the bridge; a hook with no link layer gives none, and then the chaddr is
 * all there is.
 */
static bool snoop_chaddrIsSender(struct nfq_data *pkt, const unsigned char *chaddr)
{
    struct nfqnl_msg_packet_hw *hw = nfq_get_packet_hw(pkt);

    if (hw == NULL)
        return true;
    return ntohs(hw->hw_addrlen) == 6 && memcmp(hw->hw_addr, chaddr, 6) == 0;
}

// Remove client node from the linked list by MAC address
void remove_client_state(const char *mac) 
{
    if (!mac || !client_list) 
        return;
    client_node_t *prev = NULL, *cur = client_list;
    while (cur) 
    {
        if (strcmp(cur->mac, mac) == 0) 
        {
            if (prev) 
            {
                prev->next = cur->next;
            } 
            else 
            {
                client_list = cur->next;
            }
            free(cur);
            return;
        }
        prev = cur;
        cur = cur->next;
    }
}

static void constructCommand(char *macaddr, char *cmd)
{
    snooper_priv_client_list * pNewClient;
    struct mylist_head * pos, * q;
    bool already_in_list = false;
    char macaddr_with_index[64] = {0};
    pthread_mutex_lock(&global_stats_mutex);
    mylist_safe(pos, q, &gSnoop_ClientList.list)
    {

        pNewClient= mylist_entry(pos, snooper_priv_client_list, list);
        if(!strcasecmp(pNewClient->client.remote_id, macaddr))
        {
            already_in_list = true;
            break;
        }
    }
    if(already_in_list)
    {
        msg_debug("Client:%s is present in list\n", macaddr);
        snprintf(macaddr_with_index, sizeof(macaddr_with_index), "%s_%d", macaddr, pNewClient->client.vapIndex);
        macaddr_with_index[sizeof(macaddr_with_index) - 1] = '\0';
    }
    strncpy(cmd, macaddr_with_index, sizeof(macaddr_with_index) - 1);
    msg_debug("constructCommand :%s\n", cmd);
    pthread_mutex_unlock(&global_stats_mutex);

}

#if defined (AMENITIES_NETWORK_ENABLED)
static BOOL isValidAmenityQueue(int queue_number, int *pIndex)
{
    if (NULL == pIndex)
    {
        CcspTraceError(("%s:%d, pIndex is NULL\n", __FUNCTION__, __LINE__));
        return FALSE;
    }
    if (queue_number >= AMENITY_QUEUE_BEGIN && queue_number <= AMENITY_QUEUE_END)
    {
        int iIndex = queue_number - AMENITY_QUEUE_BEGIN;
        if (iIndex < 0 || iIndex >= gAmenitySnoopMaxNumberOfClients)
        {
            CcspTraceError(("Invalid queue number: %d\n", queue_number));
            *pIndex = -1;
        }
        else
        {
            *pIndex = iIndex;
        }
        return TRUE;
    }
    return FALSE;
}
#endif /*AMENITIES_NETWORK_ENABLED*/
static void snoop_AddClientListHostname(char *pHostname, char *pRemote_id, int queue_number)
{
    snooper_priv_client_list * pNewClient;
    struct mylist_head * pos, * q;
    bool already_in_list = false;
    errno_t rc = -1;
    pthread_mutex_lock(&global_stats_mutex);
    mylist_safe(pos, q, &gSnoop_ClientList.list) {

         pNewClient= mylist_entry(pos, snooper_priv_client_list, list);
         if(!strcasecmp(pNewClient->client.remote_id, pRemote_id)) {
             already_in_list = true;
             break;
         }
    }

    if(already_in_list)
    {
          CcspTraceInfo(("Client:%s is present update hostname:%s\n", pRemote_id, pHostname));
        /* Coverity Fix CID:135307 STRING_OVERFLOW*/
        rc = strcpy_s(pNewClient->client.hostname,sizeof(pNewClient->client.hostname), pHostname);
                if(rc != EOK)
                {
                        ERR_CHK(rc);
                        pthread_mutex_unlock(&global_stats_mutex);
                        return;
                }
        /*Coverity Fix CID 144092 Buffer Overflow*/
        pNewClient->client.hostname[ sizeof(pNewClient->client.hostname) -1 ] = '\0';
    }
        /* Coverity Fix CID:135307 STRING_OVERFLOW */
        /* Coverity Fix CID:64398 DC. STRING_BUFFER */
        #if defined (AMENITIES_NETWORK_ENABLED)
        int iIndex = -1;
        if (TRUE == isValidAmenityQueue(queue_number, &iIndex))
        {
            if (iIndex == -1)
            {
                CcspTraceError(("%s:%d, Invalid Amenity Queue Number %d\n", __FUNCTION__, __LINE__, queue_number));
                pthread_mutex_unlock(&global_stats_mutex);
                return;
            }
            rc = strcpy_s(g_cAmenityHostnameForQueue[iIndex], sizeof(g_cAmenityHostnameForQueue[iIndex]), pHostname);
            if(rc != EOK)
            {
                ERR_CHK(rc);
                pthread_mutex_unlock(&global_stats_mutex);
                return;
            }
            g_cAmenityHostnameForQueue[iIndex][sizeof(g_cAmenityHostnameForQueue[iIndex]) - 1] = '\0';
            CcspTraceInfo(("Amenity Client:%s is present update hostname:%s\n", pRemote_id, pHostname));
        }
        else
        #endif /* AMENITIES_NETWORK_ENABLED */
        {
            rc = strcpy_s(g_cHostnameForQueue[queue_number], sizeof(g_cHostnameForQueue[queue_number]), pHostname);
            if(rc != EOK)
            {
                ERR_CHK(rc);
                pthread_mutex_unlock(&global_stats_mutex);
                return;
            }
            g_cHostnameForQueue[queue_number][sizeof(g_cHostnameForQueue[queue_number]) - 1] = '\0';
        }
        pthread_mutex_unlock(&global_stats_mutex);
}

static int snoop_addRelayAgentOptions(struct dhcp_packet *packet, unsigned length, int queue_number) {
    bool bDHCP = 0;
    bool bNext = 0;
    int max_msg_size;
    int circuit_id_len;
    int remote_id_len;
    unsigned option_length = 0;  /*RDKB-7435, CID-33355, init before use */
    char host_str[kSnooper_MaxHostNameLen] = {0};
    u_int8_t * option,*next_option;
	errno_t rc = -1;

    /* length is the length of the IP packet; work with the DHCP message. */
    if (length < kSnoop_DHCP_Options_Start)
        return 0;
    length -= kSnoop_DHCP_Options_Start;

	/* If we're not adding agent options to packets, we can skip
	   this. */
	if (!add_agent_options)
		return (length);

    u_int8_t * ptr,*max_len,*end,*padding = NULL;

        if ( 0 != memcmp(packet->options, DHCP_OPTIONS_COOKIE, 4) )
           return( length );

        max_len = ((u_int8_t *)packet) + gSnoopDhcpMaxAgentOptionLen;
        /* The options end with the packet; max_len is the room to add ours. */
        end = ((u_int8_t *)packet) + length;
        if (end > max_len)
            end = max_len;
        ptr = option = &packet->options[4];

        while ((option < end) && !bNext) {

            if (*option != DHO_PAD && *option != DHO_END && option + 1 >= end) {
                bNext = 1;
                bDHCP = 0;
                length = 0;
                break;
            }

            if (*option == DHO_PAD) {

                if (padding == NULL) {
                    padding = ptr;
                }

                if (ptr != option) {
                    *ptr++ = *option++;
                } else {
                    ptr = ++option; 
                }

            } else if (*option == DHO_DHCP_MESSAGE_TYPE) {
                bDHCP = 1;
                next_option = option + option[1] + 2;

                if (next_option > end) {
                    bNext = 1;
                    bDHCP = 0;
                    length = 0;
                } else {
                    padding = NULL;

                    /* Add the hostname to the client list */
                    if (*option == DHO_HOST_NAME) {
						rc = memcpy_s(host_str, sizeof(host_str), &option[2], option[1]);
                        if(rc != EOK)
                        {
                          ERR_CHK(rc);
                          return 0;
                        }
                        host_str[option[1]] = '\0';

                        snooper_dbg("host_str: %s\n", host_str);
                        snoop_AddClientListHostname(host_str, gRemote_id, queue_number);
                    }

                    if (ptr != option) {
                        memmove(ptr, option, next_option - option);
                        ptr += next_option - option;
                        option = next_option;
                    } else {
                        option = ptr = next_option;
                    }
                }

            } else if (*option == DHO_DHCP_MAX_MESSAGE_SIZE) {
                if (option + 4 > end) {
                    bNext = 1;
                    bDHCP = 0;
                    length = 0;
                    break;
                }
                max_msg_size = ntohs(*(option + 2));
                if (max_msg_size < gSnoopDhcpMaxAgentOptionLen &&
                    max_msg_size >= DHCP_MTU_MIN) {
                    max_len = ((u_int8_t *)packet) + max_msg_size;
                    if (end > max_len)
                        end = max_len;
                }
                next_option = option + option[1] + 2;
                if (next_option > end) {
                    bNext = 1;
                    bDHCP = 0;
                    length = 0;
                } else {
                    padding = NULL;

                    /* Add the hostname to the client list */
                    if (*option == DHO_HOST_NAME) {
						rc = memcpy_s(host_str, sizeof(host_str), &option[2], option[1]);
                        if(rc != EOK)
                        {
                          ERR_CHK(rc);
                          return 0;
                        }
                        host_str[option[1]] = '\0';

                        snooper_dbg("host_str: %s\n", host_str);
                        snoop_AddClientListHostname(host_str, gRemote_id, queue_number);
                    }

                    if (ptr != option) {
                        memmove(ptr, option, next_option - option);
                        ptr += next_option - option;
                        option = next_option;
                    } else {
                        option = ptr = next_option;
                    }
                }

            } else if (*option == DHO_END) {
                bNext = 1;

            } else if (*option == DHO_DHCP_AGENT_OPTIONS) {

                if (!bDHCP && agent_relay_mode != forward_and_replace) {
                    next_option = option + option[1] + 2;
                    if (next_option > end) {
                        bNext = 1;
                        bDHCP = 0;
                        length = 0;
                    } else {
                        padding = NULL;

                        /* Add the hostname to the client list */
                        if (*option == DHO_HOST_NAME) {
							rc = memcpy_s(host_str, sizeof(host_str), &option[2], option[1]);
                            if(rc != EOK)
                            {
                               ERR_CHK(rc);
                               return 0;
                            }
                            host_str[option[1]] = '\0';

                            snooper_dbg("host_str: %s\n", host_str);
                            snoop_AddClientListHostname(host_str, gRemote_id, queue_number);
                        }

                        if (ptr != option) {
                            memmove(ptr, option, next_option - option);
                            ptr += next_option - option;
                            option = next_option;
                        } else {
                            option = ptr = next_option;
                        }
                    }
                }

                if (bNext || option + 1 >= end)
                    break;

                padding = NULL;

	            switch(agent_relay_mode) {
				case forward_and_append:
			  		goto skip;
			    case forward_untouched:
					return (length);
			    case discard:
					return (0);
			    case forward_and_replace:
			    default:
					break;
				}

                /* The client may send option 82 before option 53: drop it
                   wherever it is, so that only the snooper's own is relayed. */
                next_option = option + option[1] + 2;
                if (next_option > end) {
                    bNext = 1;
                    bDHCP = 0;
                    length = 0;
                } else {
                    snooper_dbg("Skipping Client relay agent option['%d']\n", *option);
                    option = next_option;
                }

            } else {
			skip:
                next_option = option + option[1] + 2;
                if (next_option > end) {
                    bNext = 1;
                    bDHCP = 0;
                    length = 0;
                } else {
                    padding = NULL;

                    /* Add the hostname to the client list */
                    if (*option == DHO_HOST_NAME) {
						rc = memcpy_s(host_str, sizeof(host_str), &option[2], option[1]);
                        if(rc != EOK)
                        {
                          ERR_CHK(rc);
                          return 0;
                        }
                        host_str[option[1]] = '\0';

                        snooper_dbg("host_str: %s\n", host_str);
                        snoop_AddClientListHostname(host_str, gRemote_id, queue_number);
                    }

                    if (ptr != option) {
                        memmove(ptr, option, next_option - option);
                        ptr += next_option - option;
                        option = next_option;
                    } else {
                        option = ptr = next_option;
                    }
                }
            }
        }
	
        /* Inserting MAC as Hostname if DHCP Message is not having Host Name */
	if( host_str[0] == '\0' )
	{
	   snoop_AddClientListHostname(gRemote_id, gRemote_id, queue_number);
	}

        if (bDHCP) {

            if (padding != NULL) ptr = padding;

            circuit_id_len = strlen(gCircuit_id);
            remote_id_len = strlen(gRemote_id);

            if (gSnoopCircuitEnabled && gSnoopRemoteEnabled) {
                option_length = (circuit_id_len + 2) + (remote_id_len + 2);

            } else if (gSnoopCircuitEnabled && !gSnoopRemoteEnabled) {
                option_length = circuit_id_len + 2;

            } else if (!gSnoopCircuitEnabled && gSnoopRemoteEnabled) {
                option_length = remote_id_len + 2;
            }

            if ((option_length < 3) || (option_length > 255)) {
                snooper_err("Option length invalid: %d\n", option_length);
            }

            if (max_len - ptr >= option_length + 3) {

                if (gSnoopCircuitEnabled && gSnoopRemoteEnabled) {

                    *ptr++ = DHO_DHCP_AGENT_OPTIONS;
                    *ptr++ = ((circuit_id_len + 2) + (remote_id_len + 2));

                    /* Copy in the circuit id... */
                    *ptr++ = RAI_CIRCUIT_ID;
                    *ptr++ = circuit_id_len;

                    rc = memcpy_s(ptr, circuit_id_len, gCircuit_id, circuit_id_len);
                    if(rc != EOK)
                    {
                        ERR_CHK(rc);
                        return 0;
                    }             
                    ptr += circuit_id_len;

                    /* Copy in the remote id... */
                    remote_id_len = strlen(gRemote_id);

                    *ptr++ = RAI_REMOTE_ID;
                    *ptr++ = remote_id_len;

                    rc = memcpy_s(ptr, remote_id_len, gRemote_id, remote_id_len);
                    if(rc != EOK)
                    {
                        ERR_CHK(rc);
                        return 0;
                    }  
                    ptr += remote_id_len;

                } else if (gSnoopCircuitEnabled && !gSnoopRemoteEnabled) {

                    *ptr++ = DHO_DHCP_AGENT_OPTIONS;
                    *ptr++ = (circuit_id_len + 2);

                    /* Copy in the circuit id... */
                    *ptr++ = RAI_CIRCUIT_ID;
                    *ptr++ = circuit_id_len;

                    rc = memcpy_s(ptr, circuit_id_len, gCircuit_id, circuit_id_len);
                    if(rc != EOK)
                    {
                        ERR_CHK(rc);
                        return 0;
                    }
                    ptr += circuit_id_len;

                } else if (!gSnoopCircuitEnabled && gSnoopRemoteEnabled) {

                    *ptr++ = DHO_DHCP_AGENT_OPTIONS;
                    *ptr++ = (remote_id_len + 2);

                    /* Copy in the remote id... */
                    *ptr++ = RAI_REMOTE_ID;
                    *ptr++ = remote_id_len;

                    rc = memcpy_s(ptr, remote_id_len, gRemote_id, remote_id_len);
                    if(rc != EOK)
                    {
                        ERR_CHK(rc);
                        return 0;
                    }
                    ptr += remote_id_len;
                }

            }

            if (ptr < max_len) {
                *ptr++ = DHO_END;
            }

            length = ptr - ((u_int8_t *)packet);

            if (length < BOOTP_MIN_LEN) {
                rc = memset_s(ptr, BOOTP_MIN_LEN - length, DHO_PAD, BOOTP_MIN_LEN - length);
				ERR_CHK(rc);
                length =  BOOTP_MIN_LEN;
            }
        }

    return length;
}

uint16_t snoop_ipChecksum(struct iphdr * header)
{
    // clear existent IP header
    header->check = 0x0;

    // calc the checksum
    unsigned int nbytes = sizeof(struct iphdr);
    unsigned short *buf = (unsigned short *)header;
    unsigned int sum = 0;
    for (; nbytes > 1; nbytes -= 2) {
        sum += *buf++;
    }
    if (nbytes == 1) {
        sum += *(unsigned char*) buf;
    }
    sum  = (sum >> 16) + (sum & 0xFFFF);
    sum += (sum >> 16);

    return ~sum;
}

void snoop_log(void)
{
    FILE *logOut;
    int i = 0;
    errno_t rc = -1;
    snooper_priv_client_list * pClient;
    struct mylist_head * pos, * q;

    logOut = fopen(SNOOP_LOG_PATH, "w");

    if(!logOut) {
        CcspTraceError(("Could not open dhcp_snooperd.log file\n"));
        return;
    }
    fprintf(logOut, "gSnoopEnable: %d\n", gSnoopEnable);
    fprintf(logOut, "gSnoopDebugEnabled: %d\n", gSnoopDebugEnabled);

    fprintf(logOut, "Agent Circuit ID: %s\n", gCircuit_id);
    fprintf(logOut, "Agent Remote ID: %s\n", gRemote_id);

    fprintf(logOut, "gSnoopCircuitEnabled: %d\n", gSnoopCircuitEnabled);
    fprintf(logOut, "gSnoopRemoteEnabled: %d\n", gSnoopRemoteEnabled);

    fprintf(logOut, "gSnoopFirstQueueNumber: %d\n", gSnoopFirstQueueNumber);
    fprintf(logOut, "gSnoopNumberOfQueues: %d\n", gSnoopNumberOfQueues);

    for(i=gSnoopFirstQueueNumber; i < gSnoopNumberOfQueues+gSnoopFirstQueueNumber; i++) {
        fprintf(logOut, "gSnoopCircuitIDList[%d]: %s\n", i, gSnoopCircuitIDList[i]);
    }
#if defined (AMENITIES_NETWORK_ENABLED)
    for(i=0; i < gAmenitySnoopMaxNumberOfClients; i++) {
        fprintf(logOut, "gAmenitySnoopCircuitIDList[%d]: %s\n", i, gAmenitySnoopCircuitIDList[i]);
    }
#endif /* AMENITIES_NETWORK_ENABLED */
    fprintf(logOut, "kSnoop_MaxNumberOfQueues: %d\n", kSnoop_MaxNumberOfQueues);
    fprintf(logOut, "gSnoopNumCapturedPackets: %d\n", gSnoopNumCapturedPackets);

    fprintf(logOut, "gSnoopMaxNumberOfClients: %d\n", gSnoopMaxNumberOfClients);
    fprintf(logOut, "gSnoopNumberOfClients: %d\n", gSnoopNumberOfClients);

    fprintf(logOut, "Client list:\n");
    pthread_mutex_lock(&global_stats_mutex);
    mylist_safe(pos, q, &gSnoop_ClientList.list) {

         pClient= mylist_entry(pos, snooper_priv_client_list, list);

         fprintf(logOut, "pClient->client.remote_id: %s\n", pClient->client.remote_id);
         fprintf(logOut, "pClient->client.circuit_id: %s\n", pClient->client.circuit_id);
         fprintf(logOut, "pClient->client.ipv4_addr: %s\n", pClient->client.ipv4_addr);
         fprintf(logOut, "pClient->client.hostname: %s\n", pClient->client.hostname);
         fprintf(logOut, "pClient->client.dhcp_status: %s\n", pClient->client.dhcp_status);
         fprintf(logOut, "pClient->client.rssi: %d\n\n", pClient->client.rssi);
    }

    fclose(logOut);

    gpSnoop_Stats->snooper_enabled = gSnoopEnable;
    gpSnoop_Stats->snooper_debug_enabled = gSnoopDebugEnabled;
    gpSnoop_Stats->snooper_circuit_id_enabled = gSnoopCircuitEnabled;
    gpSnoop_Stats->snooper_remote_id_enabled = gSnoopRemoteEnabled;

    gpSnoop_Stats->snooper_first_queue = gSnoopFirstQueueNumber;
    gpSnoop_Stats->snooper_num_queues = gSnoopNumberOfQueues;
    gpSnoop_Stats->snooper_max_queues = kSnoop_MaxNumberOfQueues;
    gpSnoop_Stats->snooper_dhcp_packets = gSnoopNumCapturedPackets;

    gpSnoop_Stats->snooper_max_clients = gSnoopMaxNumberOfClients;
    gpSnoop_Stats->snooper_num_clients = gSnoopNumberOfClients;

    i = 0;
    mylist_safe(pos, q, &gSnoop_ClientList.list) {

         pClient= mylist_entry(pos, snooper_priv_client_list, list);

         printf("pClient->client.circuit_id[%d]: %s\n", i, pClient->client.circuit_id);
         printf("pClient->client.dhcp_status[%d]: %s\n", i, pClient->client.dhcp_status);
         printf("pClient->client.hostname[%d]: %s\n", i, pClient->client.hostname);
         printf("pClient->client.ipv4_addr[%d]: %s\n", i, pClient->client.ipv4_addr);
         printf("pClient->client.remote_id[%d]: %s\n", i, pClient->client.remote_id);
         printf("pClient->client.rssi[%d]: %d\n", i, pClient->client.rssi);

         rc = memcpy_s(&gpSnoop_Stats->snooper_clients[i],  sizeof(snooper_client_list), &pClient->client,  sizeof(snooper_client_list));
         if(rc != EOK)
         {
            ERR_CHK(rc);
            pthread_mutex_unlock(&global_stats_mutex);
            return ;
         }
         i++;
    }
    pthread_mutex_unlock(&global_stats_mutex);
}

void snoop_RemoveClientListEntry(char *pRemote_id)
{
    bool already_in_list = false;
    struct mylist_head * pos, * q;
    snooper_priv_client_list * pNewClient;
    pthread_mutex_lock(&global_stats_mutex);

    mylist_safe(pos, q, &gSnoop_ClientList.list) {

         pNewClient= mylist_entry(pos, snooper_priv_client_list, list);
         if(!strcasecmp(pNewClient->client.remote_id, pRemote_id)) {
             already_in_list = true;
             break;
         }
    }

    if(already_in_list) {

        mylist_del(pos);
        free(pNewClient);

        gSnoopNumberOfClients--;
        pthread_mutex_unlock(&global_stats_mutex);

        msg_debug("Removed from client list: %s\n", pRemote_id);
        msg_debug("Number of clients: %d\n", gSnoopNumberOfClients);
        snoop_log();
    }
    else {
        pthread_mutex_unlock(&global_stats_mutex);
    }
}

/*
This function is to check whether the XfinityWifi Client was previously a private client 
*/
static void snoop_CheckClientIsPrivate(char *pRemote_id)
{
    FILE *l_dnsfp = NULL;
    char l_cBuf[200] = {0}; 
    int ret, l_iLeaseTime; 
    char l_cDhcpClientAddr[20] = {0}; 
    char l_cIpAddr[255] = {0}; 
    char l_cHostName[255] = {0}; 

    if ((l_dnsfp = fopen(DNSMASQ_LEASES_FILE, "r")) == NULL)
    {    
        CcspTraceError(("dnsmasq.leases file open failed\n"));
        return;
    }    

    while (fgets(l_cBuf, sizeof(l_cBuf), l_dnsfp)!= NULL)
    {    
        ret = sscanf(l_cBuf, "%d %s %s %s", &l_iLeaseTime, l_cDhcpClientAddr, l_cIpAddr, l_cHostName);
        if(ret != 4)
            continue;

        if (!strcasecmp(pRemote_id, l_cDhcpClientAddr))
        {
            CcspTraceInfo(("Private Client Check: Xfinitywifi Client :%s was a private client \n", pRemote_id));
	    t2_event_d("WIFI_INFO_ClientTransitionToXfininityWifi", 1);
            break;
        }
    }
    fclose(l_dnsfp);
}

static void snoop_AddClientListEntry(char *pRemote_id, char *pCircuit_id,
                                  char *pDhcp_status, char *pIpv4_addr, char *pHostname, int rssi,int vap_index)
{
    errno_t rc = -1;
    snooper_priv_client_list * pNewClient;
    struct mylist_head * pos, * q;
    bool already_in_list = false;

    pthread_mutex_lock(&global_stats_mutex);
    mylist_safe(pos, q, &gSnoop_ClientList.list) {

         pNewClient= mylist_entry(pos, snooper_priv_client_list, list);
         if(!strcasecmp(pNewClient->client.remote_id, pRemote_id)) {
             already_in_list = true;
             break;
         }
    }

    if(!already_in_list) {

        if(gSnoopNumberOfClients < gSnoopMaxNumberOfClients) {

            pNewClient= (snooper_priv_client_list *)malloc(sizeof(snooper_priv_client_list));
                        /* Coverity Fix CID:59806 NULL_RETURNS */
                        if( pNewClient != NULL )
                        {
                           rc = memset_s(pNewClient, sizeof(snooper_priv_client_list), 0x00, sizeof(snooper_priv_client_list));
                           ERR_CHK(rc);

                          if (NULL == pCircuit_id)
                          {
                             rc = strcpy_s(pNewClient->client.remote_id, sizeof(pNewClient->client.remote_id), pRemote_id );
                             if(rc != EOK)
                             {
                                 ERR_CHK(rc);
                                 free(pNewClient);
                                 goto mutex_cleanup;
                             }
                             /* Coverity Fix CID: 144090 Buffer Overflow*/
                             pNewClient->client.remote_id[ sizeof(pNewClient->client.remote_id) -1] = '\0';
                          }
                          else
                          {
                                /* Coverity Fix  CID:135344,69252 STRING_OVERFLOW*/
                                rc = strcpy_s(pNewClient->client.remote_id, sizeof(pNewClient->client.remote_id), pRemote_id );
                                if(rc != EOK)
                                {
                                     ERR_CHK(rc);
                                     free(pNewClient);
                                     goto mutex_cleanup;
                                }
                                rc = strcpy_s(pNewClient->client.circuit_id, sizeof(pNewClient->client.circuit_id), pCircuit_id);
                                if(rc != EOK)
                                {
                                     ERR_CHK(rc);
                                     free(pNewClient);
                                     goto mutex_cleanup;
                                }
                                rc = strcpy_s(pNewClient->client.dhcp_status, sizeof(pNewClient->client.dhcp_status), pDhcp_status );
                                if(rc != EOK)
                                {
                                     ERR_CHK(rc);
                                     free(pNewClient);
                                     goto mutex_cleanup;
                                }
                                rc = strcpy_s(pNewClient->client.ipv4_addr, sizeof(pNewClient->client.ipv4_addr), pIpv4_addr);
                                if(rc != EOK)
                                {
                                     ERR_CHK(rc);
                                     free(pNewClient);
                                     goto mutex_cleanup;
                                }
                                rc = strcpy_s(pNewClient->client.hostname,  sizeof(pNewClient->client.hostname), pHostname);
                                if(rc != EOK)
                                {
                                     ERR_CHK(rc);
                                     free(pNewClient);
                                     goto mutex_cleanup;
                                }
                          }
                           pNewClient->client.rssi = rssi;
                           pNewClient->client.vapIndex = vap_index;
                           pNewClient->client.noOfTriesForOnlineCheck = 0;
                           mylist_add(&pNewClient->list, &gSnoop_ClientList.list);
                           gSnoopNumberOfClients++;
                        }
                        else
                        {
                           CcspTraceError(("%s:pNewClient attain NULL\n",__FUNCTION__));

                        }
        } else {
            CcspTraceError(("Max. number of clients %d already in list\n", gSnoopNumberOfClients));
            t2_event_d("SYS_INFO_Hotspot_MaxClients", 1);
        }
    } else {
        msg_debug("Client %s already in list.\n", pRemote_id);
                if ((NULL != pCircuit_id && '\0' != pCircuit_id[0]))
                {
                        rc = strcpy_s(pNewClient->client.remote_id, sizeof(pNewClient->client.remote_id), pRemote_id);
                        if(rc != EOK)
                        {
                                ERR_CHK(rc);
                                goto mutex_cleanup;
                        }
                        rc = strcpy_s(pNewClient->client.circuit_id, sizeof(pNewClient->client.circuit_id), pCircuit_id);
                        if(rc != EOK)
                        {
                                ERR_CHK(rc);
                                goto mutex_cleanup;
                        }
                        rc = strcpy_s(pNewClient->client.dhcp_status, sizeof(pNewClient->client.dhcp_status), pDhcp_status);
                        if(rc != EOK)
                        {
                                ERR_CHK(rc);
                                goto mutex_cleanup;
                        }
                        rc = strcpy_s(pNewClient->client.ipv4_addr, sizeof(pNewClient->client.ipv4_addr), pIpv4_addr);
                        if(rc != EOK)
                        {
                                ERR_CHK(rc);
                                goto mutex_cleanup;
                        }
                        rc = strcpy_s(pNewClient->client.hostname, sizeof(pNewClient->client.hostname), pHostname);
                        if(rc != EOK)
                        {
                                ERR_CHK(rc);
                                goto mutex_cleanup;
                        }
                }
                else
                {
                        pNewClient->client.rssi = rssi;
                        pNewClient->client.vapIndex = vap_index;
                }
    }
    mutex_cleanup:
        pthread_mutex_unlock(&global_stats_mutex);

}

static int snoop_removeRelayAgentOptions(struct dhcp_packet *packet, unsigned length, int queue_number)
{
    UNREFERENCED_PARAMETER(queue_number);
    int  mms,count = 0;
    int l_iSkipBytes = 0;
    //int  is_dhcp=0;

    u_int8_t *op = NULL, *nextop = NULL, *sp = NULL, *max = NULL, *end_pad = NULL;
    u_int8_t *end = NULL;
    unsigned olen;

    /* length is the length of the IP packet, and the options end with it.
       Removal only shrinks the message, so no limit below the packet end. */
    end = ((u_int8_t *)packet) + (length - kSnoop_DHCP_Options_Start);
    max = end;

    /* Commence processing after the cookie. */
    sp = op = &packet->options[4];

	if (NULL == op)
	{
		CcspTraceError(("Bad DHCP packet received, not proceeding further"));
		return length;
	}

    while (op < max) {

        snooper_dbg("*op: %d\n", *op);
        if (*op != DHO_PAD && *op != DHO_END && op + 1 >= max)
            return(0);
        switch (*op) {

        /* Skip padding... */
        case DHO_PAD:
            /* Remember the first pad byte so we can commandeer
             * padded space.
             *
             * XXX: Is this really a good idea?  Sure, we can
             * seemingly reduce the packet while we're looking,
             * but if the packet was signed by the client then
             * this padding is part of the checksum(RFC3118),
             * and its nonpresence would break authentication.
             */
            if (end_pad == NULL)
                end_pad = sp;

            if (sp != op)
                *sp++ = *op++;
            else
                sp = ++op;

            continue;

            /* If we see a message type, it's a DHCP packet. */
        case DHO_DHCP_MESSAGE_TYPE:
            //is_dhcp = 1;
            goto skip;
            /*
             * If there's a maximum message size option, we
             * should pay attention to it
             */
        case DHO_DHCP_MAX_MESSAGE_SIZE:
            if (op + 4 > max)
                return(0);
            mms = ntohs(*(op + 2));
            if (mms < gSnoopDhcpMaxAgentOptionLen &&
                mms >= DHCP_MTU_MIN &&
                ((u_int8_t *)packet) + mms < max)
                max = ((u_int8_t *)packet) + mms;
            goto skip;

            /* Quit immediately if we hit an End option. */
        case DHO_END:
            return length;

        case DHO_DHCP_AGENT_OPTIONS:
			msg_debug("DHCP packet length before option-82 removal is:%d\n", length);
			l_iSkipBytes = *(op + 1) + 2;
			nextop = op + op[1] + 2;
            if (nextop > max)
                return(0);
			
	    op = nextop;
	    //>>zqiu: to fix the busy loop
	   
	    while (op < max && *op != DHO_END)
	    {
		count++;
		if(count>1024) {
			fprintf(stderr, "-- %s busyloop here\n", __func__);
			msg_debug("%s busyloop here\n", __func__);
			break;
		}
		if (*op == DHO_PAD) {
			*sp++ = *op++;
			continue;
		}
		if (op + 1 >= max || op + op[1] + 2 > max)
			return(0);
		/* memmove() may overwrite op[1], so take the length first. */
		olen = op[1] + 2;
		memmove(sp, op, olen);
		sp += olen;
		op += olen;
	    }
	    if (op >= max)
		return(0);
	    //<<
	    *(sp) = DHO_END;
            length = length - l_iSkipBytes;
	    msg_debug("DHCP packet length after option-82 removal is:%d\n", length);
	    break;			

            skip:
            /* Skip over other options. */
        default:
            /* Fail if processing this option will exceed the
             * buffer(op[1] is malformed).
             */
            nextop = op + op[1] + 2;
            if (nextop > max)
                return(0);

            end_pad = NULL;

            if (sp != op) {
                memmove(sp, op, nextop - op);
                sp += nextop - op;
                op = nextop;
            } else
                op = sp = nextop;

            break;
        }
    }
    return(length);
}

static bool snoop_isValidIpAddress(char *ipAddress)
{
    struct sockaddr_in sa;
    int result = inet_pton(AF_INET, ipAddress, &(sa.sin_addr));

    return (result != 0 && sa.sin_addr.s_addr != 0);
}

// Function to calculate the elapsed time in milliseconds
static long calculate_elapsed_time(struct timespec start) {
    struct timespec now;
    clock_gettime(CLOCK_MONOTONIC, &now);
    return (now.tv_sec - start.tv_sec) * 1000 + (now.tv_nsec - start.tv_nsec) / 1000000;
}


/* The type in option 53 of a DHCP message, wherever the option sits, or 0. */
static unsigned char snoop_getMessageType(const unsigned char *pktData, int len)
{
    const unsigned char *op = pktData + kSnoop_DHCP_Option53_Offset - 2;
    const unsigned char *end = pktData + len;

    while (op < end && *op != DHO_END) {
        if (*op == DHO_PAD) {
            op++;
            continue;
        }
        if (op + 1 >= end || op + 2 + op[1] > end)
            return 0;
        if (*op == DHO_DHCP_MESSAGE_TYPE && op[1] >= 1)
            return op[2];
        op += 2 + op[1];
    }
    return 0;
}
static int snoop_packetHandler(struct nfq_q_handle * myQueue, struct nfgenmsg *msg,struct nfq_data *pkt, void *cbData) 
{
    UNREFERENCED_PARAMETER(msg);
    uint32_t queue_id = -1; /*RDKB-7435, CID-33527, init before use */
    int queue_number = *(int *)cbData;
    //uint16_t checksum;
    struct nfqnl_msg_packet_hdr *header=NULL;
    int i;
    int j=0;
    int len = 0;
	errno_t rc = -1;
    int new_data_len;
    unsigned char * pktData = NULL;
    unsigned char msg_type;
    struct iphdr *iph = NULL;
    /* Coverity Fix CID: 74885 UnInit var */
    char ipv4_addr[INET_ADDRSTRLEN] = {0};
    char macaddr_with_index[64] = {0};

    // The iptables queue number is passed when this handler is registered
    // with nfq_create_queue
    msg_debug("queue_number: %d\n", queue_number);

    if ((header = nfq_get_msg_packet_hdr(pkt))) {
        queue_id = ntohl(header->packet_id);
        msg_debug("queue_id: %u\n", queue_id);
    }

    // bootp starts at pktData[28] 
    if((len = nfq_get_payload(pkt, &pktData)) == -1)
            printf("%s:%d>  nfq_get_payload is failed \n", __FUNCTION__, __LINE__);

    /* The handler reads the client MAC and the message type at fixed offsets. */
    if (len <= kSnoop_DHCP_Option53_Offset) {
        msg_debug("Packet of %d bytes is too short for DHCP, not changed\n", len);
        return nfq_set_verdict(myQueue, queue_id, NF_ACCEPT, 0, NULL);
    }
    msg_type = snoop_getMessageType(pktData, len);
		

    if(gSnoopDebugEnabled) {
        if (len) {
            printf("%s:%d> data\n", __FUNCTION__, __LINE__);
            for (i = 0; i < len; i++) {
    
                printf("%02x ", pktData[i]);
                if (j==7) {
                    printf(" ");
                }
    
                j++;
                if (j==16) {
                    printf("\n");
                    j=0;
                }
    
            }
            printf("\n");
        }
    
        printf("%s:%d>  DHCP message type: %02x\n", __FUNCTION__, __LINE__,
               msg_type);
    
        switch (msg_type) {
        
        case kSnoop_DHCP_Discover:
            printf("%s:%d>  DHCP Discover\n", __FUNCTION__, __LINE__);
            break;
        case kSnoop_DHCP_Offer:
            printf("%s:%d>  DHCP Offer\n", __FUNCTION__, __LINE__);
            break;
        case kSnoop_DHCP_Request:
            printf("%s:%d>  DHCP Request\n", __FUNCTION__, __LINE__);
            break;
        case kSnoop_DHCP_ACK:
            printf("%s:%d>  DHCP ACK\n", __FUNCTION__, __LINE__);
            break;
        case kSnoop_DHCP_Release:
            printf("%s:%d>  DHCP Release\n", __FUNCTION__, __LINE__);
            break;
        default:
        	printf("%s:%d>  DHCP message['%d'] not supported! \n", __FUNCTION__, __LINE__, msg_type);
        	break;
        }
    }

    char mac_str[18];
    snprintf(mac_str, sizeof(mac_str), "%02x:%02x:%02x:%02x:%02x:%02x", 
                pktData[56], pktData[57], pktData[58], pktData[59], pktData[60], pktData[61]);
    bool client_msg = msg_type == kSnoop_DHCP_Discover || msg_type == kSnoop_DHCP_Request ||
                      msg_type == kSnoop_DHCP_Decline || msg_type == kSnoop_DHCP_Release ||
                      msg_type == kSnoop_DHCP_Inform;
    dhcp_client_state_t *state;

    /*
     * The state decides whether OneWifi disconnects the client in chaddr.
     * Only that client may start it or let its timer expire, and an Offer
     * or an Ack only updates it.
     */
    if (client_msg && !snoop_chaddrIsSender(pkt, &pktData[56])) {
        msg_debug("chaddr %s is not the sender of the frame, no client state\n", mac_str);
        state = NULL;
    } else if (client_msg) {
        state = get_client_state(mac_str);
        if (!state)
            msg_debug("Failed to create client state for MAC %s\n", mac_str);
    } else if (msg_type == kSnoop_DHCP_Offer || msg_type == kSnoop_DHCP_ACK) {
        state = find_client_state(mac_str);
    } else {
        state = NULL;
    }

    // Check if the timer has exceeded 3 seconds
    if (client_msg && state != NULL && state->timer_running) 
    {    
        long elapsed_time = calculate_elapsed_time(state->dhcp_timer_start);
        if (elapsed_time >= 3000) 
        { 
            if (!(state->dhcp_discover && state->dhcp_request && state->dhcp_offer && state->dhcp_ack)) 
            {
                constructCommand(mac_str, macaddr_with_index);
                if (macaddr_with_index[0] != '\0' && publish_to_onewifi(macaddr_with_index))
                {
                    char telemetry_buf[18] = {'\0'};
                    //Added marker to track the disassociated client upon DHCP failure
                    CcspTraceInfo(("DHCP_FAILED_AND_CLIENT_DISASSOCIATED: %s\n",mac_str));
                    snprintf(telemetry_buf, sizeof(telemetry_buf), "%s", mac_str);
                    t2_event_s("DHCP_FAILED_AND_CLIENT_DISASSOCIATED", telemetry_buf);
                    msg_debug("DHCP ACK not received for client MAC.Publising RBus event Timer stopped. Time elapsed: %ld s - line %d\n",
                             (elapsed_time/1000), __LINE__);
                }
            }
            state->timer_running = false;
            state->dhcp_discover = state->dhcp_request = state->dhcp_offer = state->dhcp_ack = false; // Reset for next session
            remove_client_state(mac_str);
            state = NULL;
        }
    }
    // If gSnoopEnable is not set then just send the packet out
    if (((msg_type == kSnoop_DHCP_Request) || (msg_type == kSnoop_DHCP_Discover) ||
         (msg_type == kSnoop_DHCP_Decline) || (msg_type == kSnoop_DHCP_Release) || (msg_type == kSnoop_DHCP_Inform))
        && gSnoopEnable && (gSnoopCircuitEnabled || gSnoopRemoteEnabled)) {
#if defined (AMENITIES_NETWORK_ENABLED)
        int iIndex = -1;
        if (TRUE == isValidAmenityQueue(queue_number, &iIndex))
        {
            if (iIndex == -1)
            {
                CcspTraceError(("%s:%d, Invalid Amenity Queue Number %d\n", __FUNCTION__, __LINE__, queue_number));
                return -1;
            }
            rc = strcpy_s(gCircuit_id, sizeof(gCircuit_id), gAmenitySnoopCircuitIDList[iIndex]);
        }
        else
#endif

        if(state != NULL && msg_type == kSnoop_DHCP_Discover)
        {
            msg_debug("%s:%d>  DHCP Discover\n", __FUNCTION__, __LINE__);
            if (!state->timer_running) {
                clock_gettime(CLOCK_MONOTONIC, &state->dhcp_timer_start);
                state->timer_running = true;
                state->ipv4_addr[0] = '\0';
                state->dhcp_discover = true;
                state->dhcp_request = false;
                state->dhcp_offer = false;
                state->dhcp_ack = false;
            } 
        }
        if(state !=NULL && msg_type == kSnoop_DHCP_Request)
        {
            msg_debug("%s:%d>  DHCP Request\n", __FUNCTION__, __LINE__);
            state->dhcp_request = true;
        }
        rc = strcpy_s(gCircuit_id, sizeof(gCircuit_id), gSnoopCircuitIDList[queue_number]);
	if(rc != EOK)
	{
             ERR_CHK(rc);
             return -1;
        }
        msg_debug("gCircuit_id: %s\n", gCircuit_id);
        sprintf(gRemote_id, "%02x:%02x:%02x:%02x:%02x:%02x", 
                pktData[56], pktData[57], pktData[58], pktData[59], pktData[60], pktData[61]); 
        msg_debug("gRemote_id: %s\n", gRemote_id);

        new_data_len = snoop_addRelayAgentOptions((struct dhcp_packet *)&pktData[kSnoop_DHCP_Options_Start], len, queue_number);

        // Adjust the IP payload length
#ifdef __686__
        *(uint16_t *)(pktData+2) = bswap_16(new_data_len+kSnoop_DHCP_Options_Start);
#else
        *(uint16_t *)(pktData+2) = new_data_len+kSnoop_DHCP_Options_Start;
#endif

        msg_debug("pktData[2]: %02x\n", pktData[2]);
        msg_debug("pktData[3]: %02x\n", pktData[3]);

        iph = (struct iphdr *) pktData;
        iph->check = snoop_ipChecksum(iph);

        msg_debug("iph->check: %02x\n", bswap_16(iph->check));
        msg_debug("iph->ihl: %d\n", iph->ihl);

        // Adjust the UDP payload length
#ifdef __686__
        *(uint16_t *)(pktData+24) = bswap_16(new_data_len+8);
        //*(uint16_t *)(pktData+24) = htons(new_data_len+8);
#else
        *(uint16_t *)(pktData+24) = htons(new_data_len+8);
#endif

        msg_debug("pktData[24]: %02x\n", pktData[24]);
        msg_debug("pktData[25]: %02x\n", pktData[25]);

        /*
         snoop_udpChecksum function is removed as the UDP Checksum is not added 
         in any of the DHCP packets, it is always set to zero.
        */
        // Zero the UDP checksum which is optional
        *(uint16_t *)(pktData+26) = 0;

        msg_debug("pktData[24]: %02x\n", pktData[24]);
        msg_debug("pktData[25]: %02x\n", pktData[25]);
        msg_debug("new_data_len: %d\n", new_data_len);

        if(gSnoopDebugEnabled) {

            j=14;
            printf("00 00 00 00 00 00 00 00  00 00 00 00 00 00 ");
    
            for (i = 0; i < new_data_len+kSnoop_DHCP_Options_Start; i++) {
                printf("%02x ", pktData[i]);
                if (j==7) {
                    printf(" ");
                }
    
                j++;
                if (j==16) {
                    printf("\n");
                    j=0;
                }
            }
            printf("\n");
        }

        msg_debug("Number of captured packets: %d\n", ++gSnoopNumCapturedPackets);

        snoop_log();

		if (msg_type == kSnoop_DHCP_Inform) 
		{
			inet_ntop(AF_INET, &(pktData[40]), ipv4_addr, INET_ADDRSTRLEN);
            #if defined (AMENITIES_NETWORK_ENABLED)
            int iIndex = -1;
            if (TRUE == isValidAmenityQueue(queue_number, &iIndex))
            {
                if (iIndex == -1)
                {
                    CcspTraceError(("%s:%d, Invalid Amenity Queue Number %d\n", __FUNCTION__, __LINE__, queue_number));
                    return -1;
                }
                rc = strcpy_s(g_cAmenityInformIpForQueue[iIndex], sizeof(g_cAmenityInformIpForQueue[iIndex]), ipv4_addr);
            }
            else
            #endif
			rc = strcpy_s(g_cInformIpForQueue[queue_number], sizeof(g_cInformIpForQueue[queue_number]), ipv4_addr);
		    if(rc != EOK)
		    {
		    	ERR_CHK(rc);
			    return -1;
		    }
		}

		if( msg_type == kSnoop_DHCP_Release) 
		{
            snoop_RemoveClientListEntry(gRemote_id); //Remote id is already initialized
        }
        return nfq_set_verdict(myQueue, queue_id, NF_ACCEPT, new_data_len + kSnoop_DHCP_Options_Start, pktData);

    } else {

        if ( (msg_type == kSnoop_DHCP_Offer) ||
		 	 (msg_type == kSnoop_DHCP_ACK))
	{
            if(state != NULL && msg_type == kSnoop_DHCP_Offer)
            {
                msg_debug("%s:%d>  DHCP Offer\n", __FUNCTION__, __LINE__);
                state->dhcp_offer = true;
            }
            else if(state != NULL && msg_type == kSnoop_DHCP_ACK)
            {
                msg_debug("%s:%d>  DHCP ACK\n", __FUNCTION__, __LINE__);
                memset(state->ipv4_addr, 0, sizeof(state->ipv4_addr));
                inet_ntop(AF_INET, &(pktData[44]), state->ipv4_addr, INET_ADDRSTRLEN);
                if (strcmp(state->ipv4_addr, "172.20.20.20") == 0) {
                    state->dhcp_ack = true;
                }
            }
            if (state != NULL && state->timer_running && state->dhcp_discover && state->dhcp_request && state->dhcp_offer && state->dhcp_ack) 
            {
                long elapsed_time = calculate_elapsed_time(state->dhcp_timer_start);
                msg_debug("All DHCP states completed with ACK IP 172.20.20.20 in %ld ms. Timer stopped.\n", elapsed_time);
                state->timer_running = false;
                state->dhcp_discover = state->dhcp_request = state->dhcp_offer = state->dhcp_ack = false;
                remove_client_state(mac_str);
            }
            msg_debug("%s:%d>  DHCP Offer / DHCP Ack:%d received from server \n", __FUNCTION__, __LINE__, msg_type);
			new_data_len = snoop_removeRelayAgentOptions((struct dhcp_packet *)&pktData[kSnoop_DHCP_Options_Start], len, queue_number);

            // Copy client MAC address
            sprintf(gRemote_id, "%02x:%02x:%02x:%02x:%02x:%02x", 
                    pktData[56], pktData[57], pktData[58], pktData[59], pktData[60], pktData[61]);

        	// Adjust the IP payload length
#ifdef __686__
	        *(uint16_t *)(pktData+2) = bswap_16(new_data_len);
#else
	        *(uint16_t *)(pktData+2) = new_data_len;
#endif

        	msg_debug("pktData[2]: %02x\n", pktData[2]);
	        msg_debug("pktData[3]: %02x\n", pktData[3]);

    	    iph = (struct iphdr *) pktData;
	        iph->check = snoop_ipChecksum(iph);

    	    msg_debug("iph->check: %02x\n", bswap_16(iph->check));
	        msg_debug("iph->ihl: %d\n", iph->ihl);

    	    // Adjust the UDP payload length
#ifdef __686__
	        *(uint16_t *)(pktData+24) = bswap_16(new_data_len - 20);
#else
	        *(uint16_t *)(pktData+24) = htons(new_data_len - 20);
#endif

    	    msg_debug("pktData[24]: %02x\n", pktData[24]);
        	msg_debug("pktData[25]: %02x\n", pktData[25]);

        	/*
         	 snoop_udpChecksum function is removed as the UDP Checksum is not added 
         	 in any of the DHCP packets it is always set to zero.
        	*/
        	// Zero the UDP checksum which is optional
        	*(uint16_t *)(pktData+26) = 0;

	        msg_debug("pktData[24]: %02x\n", pktData[24]);
    	    msg_debug("pktData[25]: %02x\n", pktData[25]);
        	msg_debug("new_data_len: %d\n", new_data_len);

	    	if(gSnoopDebugEnabled) {

    	        j=14;
        	    printf("00 00 00 00 00 00 00 00  00 00 00 00 00 00 ");
    
            	for (i = 0; i < new_data_len; i++) {
                	printf("%02x ", pktData[i]);
	                if (j==7) {
    	                printf(" ");
        	        }
    
            	    j++;
                	if (j==16) {
	                    printf("\n");
    	                j=0;
        	        }
             	}
            	printf("\n");
       		}

	        msg_debug("Number of captured packets: %d\n", ++gSnoopNumCapturedPackets);

			if( msg_type == kSnoop_DHCP_ACK) 
			{
                #if defined (AMENITIES_NETWORK_ENABLED)
                int iIndex = -1;
                BOOL isAmenityEnabled = isValidAmenityQueue(queue_number, &iIndex);
                if (TRUE == isAmenityEnabled)
                {
                    if (iIndex == -1)
                    {
                        CcspTraceError(("%s:%d, Invalid Amenity Queue Number %d\n", __FUNCTION__, __LINE__, queue_number));
                        return -1;
                    }
                    rc = strcpy_s(gCircuit_id, sizeof(gCircuit_id), gAmenitySnoopCircuitIDList[iIndex]);
                }
                else
                #endif
				rc = strcpy_s(gCircuit_id, sizeof(gCircuit_id), gSnoopCircuitIDList[queue_number]);
		        if(rc != EOK)
		        {
		        	ERR_CHK(rc);
			        return -1;
		        }
		        msg_debug("gCircuit_id: %s\n", gCircuit_id);
       
		     	// Copy client MAC address
	            sprintf(gRemote_id, "%02x:%02x:%02x:%02x:%02x:%02x", 
    	                pktData[56], pktData[57], pktData[58], pktData[59], pktData[60], pktData[61]);
        		msg_debug("gRemote_id: %s\n", gRemote_id);

				inet_ntop(AF_INET, &(pktData[44]), ipv4_addr, INET_ADDRSTRLEN);
				char l_cHostName[kSnooper_MaxHostNameLen];
                char *pInformIp = g_cInformIpForQueue[queue_number];
                char *pHostname = g_cHostnameForQueue[queue_number];
                #if defined (AMENITIES_NETWORK_ENABLED)
                if (TRUE == isAmenityEnabled)
                {
                    pInformIp = g_cAmenityInformIpForQueue[iIndex];
                    pHostname = g_cAmenityHostnameForQueue[iIndex];
                }
                #endif
                if (!snoop_isValidIpAddress(ipv4_addr) && snoop_isValidIpAddress(pInformIp))
                {
                    rc = strcpy_s(ipv4_addr, sizeof(ipv4_addr), pInformIp);
                    if(rc != EOK)
                    {
                        ERR_CHK(rc);
                        return -1;
                    }
                    CcspTraceWarning(("ipaddress in DHCP ACK is 0.0.0.0 get it from inform:%s\n", ipv4_addr));
                    if (!snoop_isValidIpAddress(ipv4_addr))
                    {
                        CcspTraceWarning(("IP Address in DHCP Inform is also not valid something went wrong"));
                    }
                }
				rc = strcpy_s(l_cHostName, sizeof(l_cHostName), pHostname);
		        if(rc != EOK)
		        {
		          	ERR_CHK(rc);
			        return -1;
		        }
				snoop_AddClientListEntry(gRemote_id, gCircuit_id, "ACK", ipv4_addr, l_cHostName, 0,0);
                snoop_CheckClientIsPrivate(gRemote_id);  
        	}
    	    snoop_log();

        	return nfq_set_verdict(myQueue, queue_id, NF_ACCEPT, new_data_len, pktData);
		}
        snoop_log();

        msg_debug("Number of captured packets: %d\n", ++gSnoopNumCapturedPackets);

        return nfq_set_verdict(myQueue, queue_id, NF_ACCEPT, 0, NULL);
    }
}

void updateRssiForClient(char* pRemote_id, int rssi,int vap_index)
{
    bool already_in_list = false;
    struct mylist_head * pos, * q;
    snooper_priv_client_list * pNewClient;

    pthread_mutex_lock(&global_stats_mutex);
    mylist_safe(pos, q, &gSnoop_ClientList.list)
    {
         pNewClient= mylist_entry(pos, snooper_priv_client_list, list);
         if(!strcasecmp(pNewClient->client.remote_id, pRemote_id)) {
             already_in_list = true;
             pNewClient->client.rssi = rssi;
             pNewClient->client.vapIndex = vap_index;
             break;
    }
}
    pthread_mutex_unlock(&global_stats_mutex);
    if (false == already_in_list)
    {
         msg_debug("Client :%s is not present Add to the clientlist\n", pRemote_id);
         snoop_AddClientListEntry(pRemote_id, NULL, NULL, NULL, NULL, rssi,vap_index);
    }
    else
    {
        snoop_log();
    }
}

void *dhcp_snooper_init(void *data)
{
    UNREFERENCED_PARAMETER(data);
    /* Coverity Fix CID:71609 UnInit var*/
    struct nfq_handle *nfqHandle = NULL;
    struct nfq_q_handle *myQueue = NULL;
    struct nfnl_handle *netlinkHandle = NULL;
    int status = 0;
    errno_t rc = -1;	
    int fd = 0, res = 0, i =0, j=0;
    char buf[4096] = {0};

    // Get a queue connection handle
    if (!(nfqHandle = nfq_open())) {
        CcspTraceError(("Error in nfq_open()\n"));
        exit(1);
    }

    // Unbind the handler from processing any IP packets
    if ((status = nfq_unbind_pf(nfqHandle, AF_INET)) < 0) {
        CcspTraceError(("Error in nfq_unbind_pf(): %d\n", status));
        exit(1);
    }

    // Bind this handler to process IP packets
    if ((status = nfq_bind_pf(nfqHandle, AF_INET)) < 0) {
        CcspTraceError(("Error in nfq_bind_pf(): %d\n", status));
        exit(1);
    }

    for(i=gSnoopFirstQueueNumber; i < gSnoopNumberOfQueues + gSnoopFirstQueueNumber; i++) {

      if (i > gVlanSyncDataSize)
          break;

        // Pass the queue number to the packet handler
        gPriv_data[j] = i;
        // Install a callback on each of the iptables NFQUEUE queues
        if (!(myQueue = nfq_create_queue(nfqHandle,  gVlanSyncData[i-1].queue_num, &snoop_packetHandler, &gPriv_data[j++]))) {
            CcspTraceError(("Error in nfq_create_queue(): %p\n", myQueue));
            exit(1);
        } else {
            msg_debug("Registered packet handler for queue %d\n", gVlanSyncData[i-1].queue_num);

            // Turn on packet copy mode
            if ((status = nfq_set_mode(myQueue, NFQNL_COPY_PACKET, 0xffff)) < 0) {

                CcspTraceError(("Error in nfq_set_mode(): %d\n", status));
                exit(1);
            }
        }
    }

    #if defined (AMENITIES_NETWORK_ENABLED)
    int iVar = 0;
    for (i = 0; i < gAmenitySnoopMaxNumberOfClients; i++, iVar++)
    {
        gAmenityQueueNums[iVar] = AMENITY_QUEUE_BEGIN + i;
        CcspTraceInfo(("%s:%d, i:%d, queueNum:%d\n", __FUNCTION__, __LINE__, i, gAmenityQueueNums[iVar]));
        if (!(myQueue = nfq_create_queue(nfqHandle, gAmenityQueueNums[iVar], &snoop_packetHandler, &(gAmenityQueueNums[iVar]))))
        {
            CcspTraceError(("%s:%d> Error in nfq_create_queue(): %p\n", __FUNCTION__, __LINE__, myQueue));
        }
        else
        {
            msg_debug("Registered packet handler for queue %d\n", gAmenityQueueNums[iVar]);
            // Turn on packet copy mode
            if ((status = nfq_set_mode(myQueue, NFQNL_COPY_PACKET, 0xffff)) < 0)
            {
                CcspTraceError(("%s:%d> Error in nfq_set_mode(): %d\n", __FUNCTION__, __LINE__, status));
            }
        }
    }
    #endif /* AMENITIES_NETWORK_ENABLED */
    netlinkHandle = nfq_nfnlh(nfqHandle);
    fd = nfnl_fd(netlinkHandle);
    msg_debug("%s fd=%d\n", __func__, fd);
    if (gSnoop_ClientList.list.n == NULL) {
        SET_LIST_HEAD(&gSnoop_ClientList.list);
    }

    rc = strcpy_s(gCircuit_id, sizeof(gCircuit_id), kSnoop_DefaultCircuitID);
	if(rc != EOK)
	{
		ERR_CHK(rc);
		return NULL;
	}
	rc = strcpy_s(gRemote_id, sizeof(gRemote_id), kSnoop_DefaultRemoteID);
	if(rc != EOK)
	{
		ERR_CHK(rc);
		return NULL;
	}

	CcspTraceInfo(("dhcp_snooper thread inited\n"));
    snoop_log();

    while ((res = recv(fd, buf, sizeof(buf), 0)) && res >= 0) 
	{
        msg_debug("Call nfq_handle_packet\n");
        nfq_handle_packet(nfqHandle, buf, res);
    }
    nfq_destroy_queue(myQueue);
    nfq_close(nfqHandle);
    exit(0);
}
