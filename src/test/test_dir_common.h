/* Copyright (c) 2001-2004, Roger Dingledine.
 * Copyright (c) 2004-2006, Roger Dingledine, Nick Mathewson.
 * Copyright (c) 2007-2021, The Tor Project, Inc. */
/* See LICENSE for licensing information */

#ifndef TOR_TEST_DIR_COMMON_H
#define TOR_TEST_DIR_COMMON_H

#include "core/or/or.h"
#include "feature/nodelist/networkstatus.h"

#define REASONABLY_FUTURE " reasonably-future"
#define REASONABLY_PAST " reasonably-past"

struct or_state_t;
struct node_t;
struct directory_request_t;
struct dir_connection_t;
struct testcase_t;
extern struct or_state_t *guard_test_state;
extern networkstatus_t *guard_test_consensus;
extern smartlist_t *guard_test_nodes;
extern const struct testcase_setup_t guard_test_network;
struct or_state_t *guard_test_get_state(void);
networkstatus_t *guard_test_latest_consensus(consensus_flavor_t flavor);
networkstatus_t *guard_test_live_consensus(time_t now, int flavor);
const struct node_t *guard_test_node_by_id(const char *id);
struct node_t *guard_test_mutable_node(const char *id);
void guard_test_node_free(struct node_t *node);
void *guard_test_network_setup(const struct testcase_t *testcase);
int guard_test_network_cleanup(const struct testcase_t *testcase, void *ptr);
int dir_test_have_minimum_info(void);
void *dir_test_setup_connections(void);
void dir_test_cleanup_connections(void *dispatcher);
extern struct dir_connection_t *dir_test_consensus_conn;
extern int dir_test_consensus_launches;
void dir_test_consensus_request(struct directory_request_t *req);

#define TEST_DIR_ROUTER_ID_1 3
#define TEST_DIR_ROUTER_ID_2 5
#define TEST_DIR_ROUTER_ID_3 33
#define TEST_DIR_ROUTER_ID_4 34

#define TEST_DIR_ROUTER_DD_1 78
#define TEST_DIR_ROUTER_DD_2 77
#define TEST_DIR_ROUTER_DD_3 79
#define TEST_DIR_ROUTER_DD_4 44

void dir_common_construct_consensus(char **consensus_text_md, time_t now);

int dir_common_authority_pk_init(authority_cert_t **cert1,
                       authority_cert_t **cert2,
                       authority_cert_t **cert3,
                       crypto_pk_t **sign_skey_1,
                       crypto_pk_t **sign_skey_2,
                       crypto_pk_t **sign_skey_3);

routerinfo_t * dir_common_generate_ri_from_rs(const vote_routerstatus_t *vrs);

vote_routerstatus_t * dir_common_gen_routerstatus_for_v3ns(int idx,
                                                           time_t now);

int dir_common_construct_vote_1(networkstatus_t **vote,
                        authority_cert_t *cert1,
                        crypto_pk_t *sign_skey,
                        vote_routerstatus_t * (*vrs_gen)(int idx, time_t now),
                        networkstatus_t **vote_out, int *n_vrs, time_t now,
                        int clear_rl);

int dir_common_construct_vote_2(networkstatus_t **vote,
                        authority_cert_t *cert2,
                        crypto_pk_t *sign_skey,
                        vote_routerstatus_t * (*vrs_gen)(int idx, time_t now),
                        networkstatus_t **vote_out, int *n_vrs, time_t now,
                        int clear_rl);

int dir_common_construct_vote_3(networkstatus_t **vote,
                        authority_cert_t *cert3,
                        crypto_pk_t *sign_skey,
                        vote_routerstatus_t * (*vrs_gen)(int idx, time_t now),
                        networkstatus_t **vote_out, int *n_vrs, time_t now,
                        int clear_rl);

#endif /* !defined(TOR_TEST_DIR_COMMON_H) */
