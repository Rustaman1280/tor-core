/* Copyright (c) 2001 Matej Pfajfar.
 * Copyright (c) 2001-2004, Roger Dingledine.
 * Copyright (c) 2004-2006, Roger Dingledine, Nick Mathewson.
 * Copyright (c) 2007-2021, The Tor Project, Inc. */
/* See LICENSE for licensing information */

/**
 * \file selftest.h
 * \brief Header file for selftest.c.
 **/

#ifndef TOR_SELFTEST_H
#define TOR_SELFTEST_H

struct origin_circuit_t;

/** True iff the origin circuit <b>circ</b> is a self-testing circuit: a
 * testing circuit whose last hop is ourselves, matched by Ed25519 identity.
 *
 * Not every testing circuit is one: a relay that doesn't know its address
 * builds a testing circuit to a directory authority to learn it. */
#define CIRCUIT_IS_SELFTEST(circ)                                   \
  ((circ)->base_.purpose == CIRCUIT_PURPOSE_TESTING &&              \
   router_ed25519_id_is_me(                                         \
     &(circ)->build_state->chosen_exit->ed_identity))

#ifdef HAVE_MODULE_RELAY

struct or_options_t;
#define router_all_orports_seem_reachable(opts) \
  router_orport_seems_reachable((opts),0)
int router_orport_seems_reachable(
                                         const struct or_options_t *options,
                                         int family);

void selftest_launch(struct origin_circuit_t *circ);
void router_perform_bandwidth_test(int num_circs, time_t now);

void router_orport_found_reachable(int family);

void router_reset_reachability(void);

bool selftest_has_succeeded(const struct origin_circuit_t *circ);

#else /* !defined(HAVE_MODULE_RELAY) */

#define router_all_orports_seem_reachable(opts)     \
  ((void)(opts), 0)
#define router_orport_seems_reachable(opts, fam)  \
  ((void)(opts), (void)(fam), 0)
#define router_dirport_seems_reachable(opts) \
  ((void)(opts), 0)

static inline void
selftest_launch(struct origin_circuit_t *circ)
{
  (void)circ;
  tor_assert_nonfatal_unreached();
}
static inline void
router_perform_bandwidth_test(int num_circs, time_t now)
{
  (void)num_circs;
  (void)now;
  tor_assert_nonfatal_unreached();
}
static inline int
inform_testing_reachability(const tor_addr_t *addr, uint16_t port)
{
  (void) addr;
  (void) port;
  tor_assert_nonfatal_unreached();
  return 0;
}

#define router_orport_found_reachable() \
  STMT_NIL

#define router_reset_reachability() \
  STMT_NIL

#define selftest_has_succeeded(circ) \
  ((void)(circ), true)

#endif /* defined(HAVE_MODULE_RELAY) */

#endif /* !defined(TOR_SELFTEST_H) */
