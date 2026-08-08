/*
    Authors:
        Petr Čech <pcech@redhat.com>

    Copyright (C) 2017 Red Hat

    This program is free software; you can redistribute it and/or modify
    it under the terms of the GNU General Public License as published by
    the Free Software Foundation; either version 3 of the License, or
    (at your option) any later version.

    This program is distributed in the hope that it will be useful,
    but WITHOUT ANY WARRANTY; without even the implied warranty of
    MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
    GNU General Public License for more details.

    You should have received a copy of the GNU General Public License
    along with this program.  If not, see <http://www.gnu.org/licenses/>.
*/

#include <talloc.h>
#include <tevent.h>
#include <errno.h>
#include <popt.h>
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/types.h>
#include <stdarg.h>
#include <stdlib.h>
#include <pwd.h>

#include "tests/cmocka/common_mock.h"
#include "tests/cmocka/common_mock_sysdb_objects.h"
#include "tests/cmocka/common_mock_sdap.h"
#include "providers/ad/ad_common.h"
#include "providers/ldap/ldap_common.h"
#include "providers/ldap/sdap_async_ad.h"
#include "providers/ldap/sdap_idmap.h"

#include "providers/ad/ad_opts.c"
#include "providers/ldap/sdap_async_initgroups.c"

/* Declarations from providers/ldap/sdap_async_initgroups.c */
struct sdap_get_initgr_state;
static int sdap_search_initgr_user_in_batch(struct sdap_get_initgr_state *state,
                                            struct sysdb_attrs **users,
                                            size_t count);

#define TESTS_PATH "tp_" BASE_FILE_STEM
#define TEST_CONF_DB "test_sdap_initgr_conf.ldb"
#define TEST_ID_PROVIDER "ldap"

#define TEST_DOM1_NAME "domain.test.com"
#define TEST_DOM2_NAME "subdom1.domain.test.com"
#define TEST_DOM3_NAME "another_domain.test.com"

#define OBJECT_BASE_DN1 "dc=domain,dc=test,dc=com,cn=sysdb"
#define OBJECT_BASE_DN2 "dc=subdom1,dc=domain,dc=test,dc=com,cn=sysdb"
#define OBJECT_BASE_DN3 "dc=another_domain,dc=test,dc=com,cn=sysdb"

#define TEST_USER_1 "test_user_1"
#define TEST_USER_2 "test_user_2"
#define TEST_USER_3 "test_user_3"

const char *domains[] = { TEST_DOM1_NAME,
                          TEST_DOM2_NAME,
                          TEST_DOM3_NAME,
                          NULL };

const char *object_bases[] = { OBJECT_BASE_DN1,
                               OBJECT_BASE_DN2,
                               OBJECT_BASE_DN3,
                               NULL };

const char *test_users[] = { TEST_USER_1,
                             TEST_USER_2,
                             TEST_USER_3,
                             NULL };

enum mock_groups_req_kind {
    MOCK_GROUPS_BATCH,
    MOCK_GROUPS_SINGLE,
};

struct mock_groups_req_state {
    enum mock_groups_req_kind kind;
};

static bool mock_batch_fallback;
static size_t mock_batch_fallback_start;
static int mock_batch_dp_error;
static int mock_batch_sdap_error;
static errno_t mock_batch_recv_error;
static size_t mock_batch_calls;
static size_t mock_single_calls;
static const char *mock_single_sids[SDAP_GROUP_SIDS_PER_BATCH];
static int mock_single_filter_types[SDAP_GROUP_SIDS_PER_BATCH];
static bool mock_single_noexist_delete[SDAP_GROUP_SIDS_PER_BATCH];
static bool mock_single_no_members[SDAP_GROUP_SIDS_PER_BATCH];
static bool mock_single_set_non_posix[SDAP_GROUP_SIDS_PER_BATCH];
static bool mock_single_mpg[SDAP_GROUP_SIDS_PER_BATCH];

struct tevent_req *sdap_get_and_parse_generic_send(
                                                   TALLOC_CTX *mem_ctx,
                                                   struct tevent_context *ev,
                                                   struct sdap_options *opts,
                                                   struct sdap_handle *sh,
                                                   const char *search_base,
                                                   int scope,
                                                   const char *filter,
                                                   const char **attrs,
                                                   struct sdap_attr_map *map,
                                                   int map_num_attrs,
                                                   int attrsonly,
                                                   LDAPControl **serverctrls,
                                                   LDAPControl **clientctrls,
                                                   int sizelimit,
                                                   int timeout,
                                                   bool allow_paging)
{
    return test_req_succeed_send(mem_ctx, ev);
}

int sdap_get_and_parse_generic_recv_ex(struct tevent_req *req,
                                       TALLOC_CTX *mem_ctx,
                                       size_t *reply_count,
                                       struct sysdb_attrs ***reply,
                                       bool *incomplete)
{
    TEVENT_REQ_RETURN_ON_ERROR(req);

    *reply_count = sss_mock_type(size_t);
    *reply = sss_mock_ptr_type(struct sysdb_attrs **);
    if (incomplete != NULL) {
        *incomplete = sss_mock_type(bool);
    }

    return sss_mock_type(int);
}

static struct tevent_req *mock_groups_req_send(
                                            TALLOC_CTX *mem_ctx,
                                            struct tevent_context *ev,
                                            enum mock_groups_req_kind kind)
{
    struct tevent_req *req;
    struct mock_groups_req_state *state;

    req = tevent_req_create(mem_ctx, &state, struct mock_groups_req_state);
    assert_non_null(req);
    state->kind = kind;
    tevent_req_done(req);
    return tevent_req_post(req, ev);
}

struct tevent_req *groups_get_by_sids_send(TALLOC_CTX *mem_ctx,
                                           struct tevent_context *ev,
                                           struct sdap_id_ctx *ctx,
                                           struct sdap_domain *sdom,
                                           struct sdap_id_conn_ctx *conn,
                                           const char * const *sids,
                                           size_t num_sids)
{
    assert_non_null(sdom);
    assert_non_null(sids);
    assert_true(num_sids > 0);
    mock_batch_calls++;
    return mock_groups_req_send(mem_ctx, ev, MOCK_GROUPS_BATCH);
}

struct tevent_req *groups_get_send(TALLOC_CTX *mem_ctx,
                                   struct tevent_context *ev,
                                   struct sdap_id_ctx *ctx,
                                   struct sdap_domain *sdom,
                                   struct sdap_id_conn_ctx *conn,
                                   const char *filter_value,
                                   int filter_type,
                                   bool noexist_delete,
                                   bool no_members,
                                   bool set_non_posix)
{
    assert_true(mock_single_calls < SDAP_GROUP_SIDS_PER_BATCH);
    mock_single_sids[mock_single_calls] = filter_value;
    mock_single_filter_types[mock_single_calls] = filter_type;
    mock_single_noexist_delete[mock_single_calls] = noexist_delete;
    mock_single_no_members[mock_single_calls] = no_members;
    mock_single_set_non_posix[mock_single_calls] = set_non_posix;
    mock_single_mpg[mock_single_calls] = sss_domain_is_mpg(sdom->dom);
    mock_single_calls++;
    return mock_groups_req_send(mem_ctx, ev, MOCK_GROUPS_SINGLE);
}

int groups_get_recv_ex(struct tevent_req *req, int *dp_error_out,
                       int *sdap_ret, bool *batch_fallback,
                       size_t *batch_fallback_start)
{
    struct mock_groups_req_state *state;

    state = tevent_req_data(req, struct mock_groups_req_state);
    assert_int_equal(state->kind, MOCK_GROUPS_BATCH);
    if (dp_error_out != NULL) {
        *dp_error_out = mock_batch_dp_error;
    }
    if (sdap_ret != NULL) {
        *sdap_ret = mock_batch_sdap_error;
    }
    if (batch_fallback != NULL) {
        *batch_fallback = mock_batch_fallback;
    }
    if (batch_fallback_start != NULL) {
        *batch_fallback_start = mock_batch_fallback_start;
    }
    return mock_batch_recv_error;
}

int groups_get_recv(struct tevent_req *req, int *dp_error_out, int *sdap_ret)
{
    struct mock_groups_req_state *state;

    state = tevent_req_data(req, struct mock_groups_req_state);
    assert_int_equal(state->kind, MOCK_GROUPS_SINGLE);
    if (dp_error_out != NULL) {
        *dp_error_out = DP_ERR_OK;
    }
    if (sdap_ret != NULL) {
        *sdap_ret = EOK;
    }
    return EOK;
}

static void mock_groups_reset(bool fallback, size_t fallback_start)
{
    mock_batch_fallback = fallback;
    mock_batch_fallback_start = fallback_start;
    mock_batch_dp_error = DP_ERR_OK;
    mock_batch_sdap_error = fallback ? ENOENT : EOK;
    mock_batch_recv_error = EOK;
    mock_batch_calls = 0;
    mock_single_calls = 0;
    memset(mock_single_sids, 0, sizeof(mock_single_sids));
}

/* ====================== Utilities =============================== */

struct test_sdap_initgr_ctx {
    struct sss_test_ctx *tctx;
};

static struct passwd **get_users(TALLOC_CTX *ctx)
{
    struct passwd **passwds = NULL;
    char *homedir = NULL;
    size_t user_count = 0;

    for (int i = 0; test_users[i] != NULL; i++) {
        user_count++;
    }
    passwds = talloc_array(ctx, struct passwd *, user_count);
    assert_non_null(passwds);

    for (int i = 0; i < user_count; i++) {
        passwds[i] = talloc(passwds, struct passwd);
        assert_non_null(passwds[i]);

        homedir = talloc_strdup_append(homedir, "/home/");
        homedir = talloc_strdup_append(homedir, test_users[i]);

        passwds[i]->pw_name = discard_const(test_users[i]);
        passwds[i]->pw_uid = 567 + i;
        passwds[i]->pw_gid = 890 + i;
        passwds[i]->pw_dir = talloc_strdup(passwds[i], homedir);
        passwds[i]->pw_gecos = discard_const(test_users[i]);
        passwds[i]->pw_shell = discard_const("/bin/sh");
        passwds[i]->pw_passwd = discard_const("*");

        talloc_zfree(homedir);
    }

    return passwds;
}

static struct sss_test_conf_param **get_params(TALLOC_CTX *ctx)
{
    struct sss_test_conf_param **params;
    char *user_base_dn = NULL;
    char *group_base_dn = NULL;
    size_t base_count = 0;

    for (int i = 0; object_bases[i] != NULL; i++) {
        base_count++;
    }

    params = talloc_array(ctx, struct sss_test_conf_param *, base_count + 1);
    assert_non_null(params);

    for (int i = 0; i < base_count; i++) {
        params[i] = talloc(params, struct sss_test_conf_param);
        assert_non_null(params[i]);

        user_base_dn = talloc_strdup_append(user_base_dn, "cn=users,");
        user_base_dn = talloc_strdup_append(user_base_dn, object_bases[i]);

        group_base_dn = talloc_strdup_append(group_base_dn, "cn=groups,");
        group_base_dn = talloc_strdup_append(group_base_dn, object_bases[i]);

        params[i] = talloc_array(params[i], struct sss_test_conf_param, 5);
        params[i][0].key = "ldap_schema";
        params[i][0].value = "rfc2307bis";
        params[i][1].key = "ldap_search_base";
        params[i][1].value = talloc_strdup(params[i], object_bases[i]);
        params[i][2].key = "ldap_user_search_base";
        params[i][2].value = talloc_strdup(params[i], user_base_dn);
        params[i][3].key = "ldap_group_search_base";
        params[i][3].value = talloc_strdup(params[i], group_base_dn);
        params[i][4].key = NULL;
        params[i][4].value = NULL;

        talloc_zfree(user_base_dn);
        talloc_zfree(group_base_dn);
    }

    return params;
}

struct sss_domain_info *get_domain_info(struct sss_domain_info *domain,
                                        const char *domain_name)
{
    struct sss_domain_info *dom = domain;

    while(dom != NULL) {
        if (strcmp(dom->name, domain_name) == 0) {
            break;
        }
        dom = dom->next;
    }

    return dom;
}

struct sdap_get_initgr_state *prepare_state(struct test_sdap_initgr_ctx *ctx,
                                            const char **domain_names)
{
    struct sdap_get_initgr_state *state;
    struct sss_domain_info *dom_info = NULL;
    struct sss_domain_info *recent_dom_info = NULL;

    state = talloc_zero(ctx->tctx, struct sdap_get_initgr_state);
    assert_non_null(state);

    for (int i=0; domain_names[i] != NULL; i++) {
        dom_info = get_domain_info(ctx->tctx->dom, domain_names[i]);
        assert_non_null(dom_info);

        if (i == 0) {
            state->dom = dom_info;
            recent_dom_info = state->dom;
        } else {
            recent_dom_info->next = dom_info;
            recent_dom_info = recent_dom_info->next;
        }
    }
    assert_non_null(state->dom);
    assert_non_null(recent_dom_info);
    recent_dom_info->next = NULL;

    state->opts = mock_sdap_options_ldap(state, state->dom,
                                         ctx->tctx->confdb,
                                         ctx->tctx->conf_dom_path);
    assert_non_null(state->opts);

    return state;
}

/* TODO: This function is copied from test_nss_srv.c
 *       It could be fine move both to one place,
 *       for example src/tests/common_sysdb.c
 */
static errno_t store_user(TALLOC_CTX *ctx,
                          struct sss_domain_info *dom,
                          struct passwd *user,
                          struct sysdb_attrs *attrs,
                          time_t cache_update)
{
    errno_t ret;
    char *fqname;

    fqname = sss_create_internal_fqname(ctx,
                                        user->pw_name,
                                        dom->name);
    if (fqname == NULL) {
        return ENOMEM;
    }

    /* Prime the cache with a valid user */
    ret = sysdb_store_user(dom,
                           fqname,
                           user->pw_passwd,
                           user->pw_uid,
                           user->pw_gid,
                           user->pw_gecos,
                           user->pw_dir,
                           user->pw_shell,
                           NULL, attrs,
                           NULL, 300, cache_update);
    talloc_free(fqname);

    return ret;
}

/* ====================== Setup =============================== */

static int test_sdap_initgr_setup_one_domain(void **state)
{
    struct test_sdap_initgr_ctx *test_ctx;
    struct sss_test_conf_param **params;

    assert_true(leak_check_setup());

    test_ctx = talloc_zero(global_talloc_context, struct test_sdap_initgr_ctx);
    assert_non_null(test_ctx);

    params = get_params(test_ctx);
    assert_non_null(params);

    test_ctx->tctx = create_dom_test_ctx(test_ctx, TESTS_PATH,
                                         TEST_CONF_DB, domains[0],
                                         TEST_ID_PROVIDER, params[0]);
    assert_non_null(test_ctx->tctx);

    check_leaks_push(test_ctx);
    *state = test_ctx;
    return 0;
}

static int test_sdap_initgr_setup_multi_domains(void **state)
{
    struct test_sdap_initgr_ctx *test_ctx;
    struct sss_test_conf_param **params;

    assert_true(leak_check_setup());

    test_ctx = talloc_zero(global_talloc_context, struct test_sdap_initgr_ctx);
    assert_non_null(test_ctx);

    params = get_params(test_ctx);
    assert_non_null(params);

    test_ctx->tctx = create_multidom_test_ctx(test_ctx, TESTS_PATH,
                                              TEST_CONF_DB, domains,
                                              TEST_ID_PROVIDER, params);
    assert_non_null(test_ctx->tctx);

    check_leaks_push(test_ctx);
    *state = test_ctx;
    return 0;
}

static int test_sdap_initgr_setup_other_multi_domains(void **state)
{
    struct test_sdap_initgr_ctx *test_ctx;
    struct sss_test_conf_param **params;
    const char *domains_vith_other[] = { TEST_DOM1_NAME,
                                         TEST_DOM3_NAME,
                                         NULL };

    assert_true(leak_check_setup());

    test_ctx = talloc_zero(global_talloc_context, struct test_sdap_initgr_ctx);
    assert_non_null(test_ctx);

    params = get_params(test_ctx);
    assert_non_null(params);

    test_ctx->tctx = create_multidom_test_ctx(test_ctx, TESTS_PATH,
                                              TEST_CONF_DB, domains_vith_other,
                                              TEST_ID_PROVIDER, params);
    assert_non_null(test_ctx->tctx);

    check_leaks_push(test_ctx);
    *state = test_ctx;
    return 0;
}

static int test_sdap_initgr_teardown(void **state)
{
    struct test_sdap_initgr_ctx *test_ctx;

    test_ctx = talloc_get_type(*state, struct test_sdap_initgr_ctx);
    assert_non_null(test_ctx);

    assert_true(check_leaks_pop(test_ctx) == true);
    talloc_free(test_ctx);
    assert_true(leak_check_teardown());
    return 0;
}

/* ====================== The tests =============================== */

static void test_user_is_on_batch(void **state)
{
    struct test_sdap_initgr_ctx *test_ctx;
    struct sdap_get_initgr_state *initgr_state;
    const char *domains_set[] = { domains[0], NULL };
    struct sss_domain_info *dom1_info = NULL;
    struct sss_domain_info *dom2_info = NULL;
    struct passwd **passwd_users;
    struct sysdb_attrs **users;
    const char *user_name;
    errno_t ret;

    test_ctx = talloc_get_type(*state, struct test_sdap_initgr_ctx);
    assert_non_null(test_ctx);

    dom1_info = get_domain_info(test_ctx->tctx->dom, domains[0]);
    assert_non_null(dom1_info);
    dom2_info = get_domain_info(test_ctx->tctx->dom, domains[1]);
    assert_non_null(dom2_info);

    initgr_state = prepare_state(test_ctx, domains_set);
    assert_non_null(initgr_state);

    passwd_users = get_users(test_ctx);
    assert_non_null(passwd_users);

    ret = store_user(test_ctx, dom1_info, passwd_users[0], NULL, 0);
    assert_int_equal(ret, 0);
    ret = store_user(test_ctx, dom2_info, passwd_users[1], NULL, 0);
    assert_int_equal(ret, 0);

    users = talloc_array(test_ctx, struct sysdb_attrs *, 2);
    users[0] = mock_sysdb_user(users, object_bases[0],
                               passwd_users[0]->pw_uid,
                               passwd_users[0]->pw_name);
    users[1] = mock_sysdb_user(users, object_bases[1],
                               passwd_users[1]->pw_uid,
                               passwd_users[1]->pw_name);

    ret = sdap_search_initgr_user_in_batch(initgr_state, users, 2);
    assert_int_equal(ret, 0);

    ret = sysdb_attrs_get_string(initgr_state->orig_user, "name", &user_name);
    assert_int_equal(ret, 0);
    assert_string_equal(user_name, passwd_users[0]->pw_name);

    talloc_zfree(initgr_state);
    talloc_zfree(passwd_users);
    talloc_zfree(users);
}

static void test_user_is_from_subdomain(void **state)
{
    struct test_sdap_initgr_ctx *test_ctx;
    struct sdap_get_initgr_state *initgr_state;
    const char *domains_set[] = { domains[0], NULL };
    struct sss_domain_info *dom_info = NULL;
    struct passwd **passwd_users;
    struct sysdb_attrs **users;
    const char *user_name;
    errno_t ret;

    test_ctx = talloc_get_type(*state, struct test_sdap_initgr_ctx);
    assert_non_null(test_ctx);

    dom_info = get_domain_info(test_ctx->tctx->dom, domains[0]);
    assert_non_null(dom_info);

    initgr_state = prepare_state(test_ctx, domains_set);
    assert_non_null(initgr_state);

    passwd_users = get_users(test_ctx);
    assert_non_null(passwd_users);

    ret = store_user(test_ctx, dom_info, passwd_users[0], NULL, 0);
    assert_int_equal(ret, 0);

    users = talloc_array(test_ctx, struct sysdb_attrs *, 1);
    users[0] = mock_sysdb_user(users, object_bases[1],
                               passwd_users[1]->pw_uid,
                               passwd_users[1]->pw_name);

    const char *original_dn = NULL;
    ret = sysdb_attrs_get_string(users[0], SYSDB_ORIG_DN, &original_dn);

    ret = sdap_search_initgr_user_in_batch(initgr_state, users, 1);
    assert_int_equal(ret, 0);

    ret = sysdb_attrs_get_string(initgr_state->orig_user, "name", &user_name);
    assert_int_equal(ret, 0);
    assert_string_equal(user_name, passwd_users[1]->pw_name);

    talloc_zfree(initgr_state);
    talloc_zfree(passwd_users);
    talloc_zfree(users);
}

static void test_user_is_from_another_domain(void **state)
{
    struct test_sdap_initgr_ctx *test_ctx;
    struct sdap_get_initgr_state *initgr_state;
    const char *domains_set[] = { domains[0], domains[2], NULL };
    struct sss_domain_info *dom_info = NULL;
    struct sss_domain_info *other_dom_info = NULL;
    struct sdap_domain *other_sdom = NULL;
    struct passwd **passwd_users;
    struct sysdb_attrs **users;
    errno_t ret;

    test_ctx = talloc_get_type(*state, struct test_sdap_initgr_ctx);
    assert_non_null(test_ctx);

    dom_info = get_domain_info(test_ctx->tctx->dom, domains[0]);
    assert_non_null(dom_info);

    initgr_state = prepare_state(test_ctx, domains_set);
    assert_non_null(initgr_state);

    other_dom_info = get_domain_info(test_ctx->tctx->dom, domains[2]);
    assert_non_null(other_dom_info);

    ret = sdap_domain_add(initgr_state->opts, other_dom_info, &other_sdom);
    assert_int_equal(ret, EOK);

    talloc_zfree(other_sdom->search_bases);
    other_sdom->search_bases = talloc_array(other_sdom,
                                            struct sdap_search_base *, 2);
    assert_non_null(other_sdom->search_bases);
    other_sdom->search_bases[1] = NULL;

    ret = sdap_create_search_base(other_sdom,
                                  sysdb_ctx_get_ldb(dom_info->sysdb),
                                  object_bases[2],
                                  LDAP_SCOPE_SUBTREE, NULL,
                                  &other_sdom->search_bases[0]);
    assert_int_equal(ret, EOK);

    passwd_users = get_users(test_ctx);
    assert_non_null(passwd_users);

    ret = store_user(test_ctx, dom_info, passwd_users[0], NULL, 0);
    assert_int_equal(ret, 0);

    users = talloc_array(test_ctx, struct sysdb_attrs *, 1);
    users[0] = mock_sysdb_user(users, object_bases[2],
                               passwd_users[2]->pw_uid,
                               passwd_users[2]->pw_name);

    ret = sdap_search_initgr_user_in_batch(initgr_state, users, 1);
    assert_int_equal(ret, EINVAL);

    talloc_zfree(initgr_state);
    talloc_zfree(passwd_users);
    talloc_zfree(users);
}

static void test_group_sid_batch_filter(void **state)
{
    struct test_sdap_initgr_ctx *test_ctx;
    TALLOC_CTX *tmp_ctx;
    struct sdap_attr_map group_map[SDAP_OPTS_GROUP] = { 0 };
    const char *sids[SDAP_GROUP_SIDS_PER_BATCH + 1];
    char *filter = NULL;
    size_t i;
    errno_t ret;

    test_ctx = talloc_get_type(*state, struct test_sdap_initgr_ctx);
    assert_non_null(test_ctx);
    tmp_ctx = talloc_new(test_ctx);
    assert_non_null(tmp_ctx);

    group_map[SDAP_OC_GROUP].name = discard_const("group");
    group_map[SDAP_AT_GROUP_NAME].name = discard_const("sAMAccountName");
    group_map[SDAP_AT_GROUP_OBJECTSID].name = discard_const("objectSID");

    sids[0] = "S-1-5-21-1";
    sids[1] = "S-1-5-21-2*(test)";
    ret = groups_get_by_sids_build_filter(tmp_ctx, group_map, sids, 2,
                                          &filter);
    assert_int_equal(ret, EOK);
    assert_string_equal(filter,
        "(&(|(objectSID=S-1-5-21-1)"
        "(objectSID=S-1-5-21-2\\2a\\28test\\29))"
        "(objectClass=group)(sAMAccountName=*))");

    for (i = 0; i < SDAP_GROUP_SIDS_PER_BATCH + 1; i++) {
        sids[i] = "S-1-5-21-1";
    }

    ret = groups_get_by_sids_build_filter(tmp_ctx, group_map, sids,
                                          SDAP_GROUP_SIDS_PER_BATCH, &filter);
    assert_int_equal(ret, EOK);

    ret = groups_get_by_sids_build_filter(tmp_ctx, group_map, sids,
                                          SDAP_GROUP_SIDS_PER_BATCH + 1,
                                          &filter);
    assert_int_equal(ret, E2BIG);
    assert_null(filter);

    ret = groups_get_by_sids_build_filter(tmp_ctx, group_map, sids, 0,
                                          &filter);
    assert_int_equal(ret, EINVAL);
    assert_null(filter);

    talloc_free(tmp_ctx);
}

static struct sysdb_attrs *batch_group_with_sid(TALLOC_CTX *mem_ctx,
                                                const char *sid)
{
    struct sysdb_attrs *attrs;
    errno_t ret;

    attrs = sysdb_new_attrs(mem_ctx);
    assert_non_null(attrs);

    if (sid != NULL) {
        ret = sysdb_attrs_add_string(attrs, SYSDB_SID, sid);
        assert_int_equal(ret, EOK);
    }

    return attrs;
}

static void test_group_sid_batch_order(void **state)
{
    struct test_sdap_initgr_ctx *test_ctx;
    TALLOC_CTX *tmp_ctx;
    struct sdap_options *opts;
    const char *requested[] = { "S-1-5-21-1", "S-1-5-21-2" };
    const char *duplicate_requested[] = {
        "S-1-5-21-1", "S-1-5-21-2", "S-1-5-21-1"
    };
    struct sysdb_attrs *group_a;
    struct sysdb_attrs *group_a_duplicate;
    struct sysdb_attrs *group_b;
    struct sysdb_attrs *group_c;
    struct sysdb_attrs *group_missing_sid;
    struct sysdb_attrs *group_multi_sid;
    struct sysdb_attrs *raw[3];
    struct sysdb_attrs **ordered = NULL;
    errno_t ret;

    test_ctx = talloc_get_type(*state, struct test_sdap_initgr_ctx);
    assert_non_null(test_ctx);
    tmp_ctx = talloc_new(test_ctx);
    assert_non_null(tmp_ctx);

    opts = mock_sdap_options_ldap(tmp_ctx, test_ctx->tctx->dom,
                                  test_ctx->tctx->confdb,
                                  test_ctx->tctx->conf_dom_path);
    assert_non_null(opts);
    assert_string_equal(opts->group_map[SDAP_AT_GROUP_OBJECTSID].sys_name,
                        SYSDB_SID);

    group_a = batch_group_with_sid(tmp_ctx, requested[0]);
    group_a_duplicate = batch_group_with_sid(tmp_ctx, requested[0]);
    group_b = batch_group_with_sid(tmp_ctx, requested[1]);
    group_c = batch_group_with_sid(tmp_ctx, "S-1-5-21-3");
    group_missing_sid = batch_group_with_sid(tmp_ctx, NULL);
    group_multi_sid = batch_group_with_sid(tmp_ctx, requested[0]);
    ret = sysdb_attrs_add_string(group_multi_sid, SYSDB_SID, requested[1]);
    assert_int_equal(ret, EOK);

    raw[0] = group_b;
    raw[1] = group_a;
    ret = sdap_get_groups_batch_order(tmp_ctx, opts, requested, 2,
                                      raw, 2, &ordered);
    assert_int_equal(ret, EOK);
    assert_ptr_equal(ordered[0], group_a);
    assert_ptr_equal(ordered[1], group_b);
    assert_null(ordered[2]);
    talloc_zfree(ordered);

    raw[0] = group_a;
    ret = sdap_get_groups_batch_order(tmp_ctx, opts, requested, 2,
                                      raw, 1, &ordered);
    assert_int_equal(ret, ENOENT);
    assert_null(ordered);

    raw[0] = group_a;
    raw[1] = group_c;
    ret = sdap_get_groups_batch_order(tmp_ctx, opts, requested, 2,
                                      raw, 2, &ordered);
    assert_int_equal(ret, ENOENT);
    assert_null(ordered);

    raw[0] = group_a;
    raw[1] = group_a_duplicate;
    raw[2] = group_b;
    ret = sdap_get_groups_batch_order(tmp_ctx, opts, requested, 2,
                                      raw, 3, &ordered);
    assert_int_equal(ret, ENOENT);
    assert_null(ordered);

    raw[0] = group_a;
    raw[1] = group_missing_sid;
    ret = sdap_get_groups_batch_order(tmp_ctx, opts, requested, 2,
                                      raw, 2, &ordered);
    assert_int_equal(ret, ENOENT);
    assert_null(ordered);

    raw[0] = group_a;
    raw[1] = group_multi_sid;
    ret = sdap_get_groups_batch_order(tmp_ctx, opts, requested, 2,
                                      raw, 2, &ordered);
    assert_int_equal(ret, ENOENT);
    assert_null(ordered);

    raw[0] = group_a;
    raw[1] = group_b;
    ret = sdap_get_groups_batch_order(tmp_ctx, opts, duplicate_requested, 3,
                                      raw, 2, &ordered);
    assert_int_equal(ret, ENOENT);
    assert_null(ordered);

    talloc_free(tmp_ctx);
}

static void test_group_sid_batch_partial_fallback(void **state)
{
    struct test_sdap_initgr_ctx *test_ctx;
    TALLOC_CTX *tmp_ctx;
    struct sdap_options *opts;
    struct sdap_search_base *first_base;
    struct sdap_handle *sh;
    struct tevent_req *req;
    struct sysdb_attrs *base_one_groups[1];
    struct ldb_message *msg = NULL;
    const char *requested[] = { "S-1-5-21-1", "S-1-5-21-2" };
    bool batch_fallback = false;
    errno_t ret;

    test_ctx = talloc_get_type(*state, struct test_sdap_initgr_ctx);
    assert_non_null(test_ctx);
    tmp_ctx = talloc_new(test_ctx);
    assert_non_null(tmp_ctx);

    opts = mock_sdap_options_ldap(tmp_ctx, test_ctx->tctx->dom,
                                  test_ctx->tctx->confdb,
                                  test_ctx->tctx->conf_dom_path);
    assert_non_null(opts);
    assert_non_null(opts->sdom->group_search_bases);
    first_base = opts->sdom->group_search_bases[0];
    assert_non_null(first_base);

    opts->sdom->group_search_bases = talloc_array(opts->sdom,
                                                   struct sdap_search_base *,
                                                   3);
    assert_non_null(opts->sdom->group_search_bases);
    opts->sdom->group_search_bases[0] = first_base;
    opts->sdom->group_search_bases[1] = first_base;
    opts->sdom->group_search_bases[2] = NULL;

    base_one_groups[0] = batch_group_with_sid(tmp_ctx, requested[0]);

    will_return(sdap_get_and_parse_generic_recv_ex, (size_t) 1);
    will_return(sdap_get_and_parse_generic_recv_ex, base_one_groups);
    will_return(sdap_get_and_parse_generic_recv_ex, true);
    will_return(sdap_get_and_parse_generic_recv_ex, EOK);

    /* The second base could complete the requested set, but an incomplete
     * first base must force replay before another search is issued. */

    sh = mock_sdap_handle(tmp_ctx);
    assert_non_null(sh);
    req = sdap_get_groups_send_ex(tmp_ctx, test_ctx->tctx->ev, opts->sdom,
                               opts, sh, NULL, "(objectClass=group)", 30,
                               SDAP_LOOKUP_BATCH, true, requested, 2);
    assert_non_null(req);

    while (tevent_req_is_in_progress(req)) {
        tevent_loop_once(test_ctx->tctx->ev);
    }

    ret = sdap_get_groups_recv_ex(req, NULL, NULL, &batch_fallback, NULL);
    assert_int_equal(ret, ENOENT);
    assert_true(batch_fallback);

    ret = sysdb_search_group_by_sid_str(tmp_ctx, test_ctx->tctx->dom,
                                        requested[0], NULL, &msg);
    assert_int_equal(ret, ENOENT);
    ret = sysdb_search_group_by_sid_str(tmp_ctx, test_ctx->tctx->dom,
                                        requested[1], NULL, &msg);
    assert_int_equal(ret, ENOENT);

    talloc_free(tmp_ctx);
}

static void test_group_sid_batch_duplicate_raw_fallback(void **state)
{
    struct test_sdap_initgr_ctx *test_ctx;
    TALLOC_CTX *tmp_ctx;
    struct sdap_options *opts;
    struct sdap_search_base *first_base;
    struct sdap_handle *sh;
    struct tevent_req *req;
    struct sysdb_attrs *base_one_groups[2];
    struct sysdb_attrs *base_two_groups[1];
    struct ldb_message *msg = NULL;
    const char *requested[] = { "S-1-5-21-1", "S-1-5-21-2" };
    bool batch_fallback = false;
    errno_t ret;

    test_ctx = talloc_get_type(*state, struct test_sdap_initgr_ctx);
    assert_non_null(test_ctx);
    tmp_ctx = talloc_new(test_ctx);
    assert_non_null(tmp_ctx);

    opts = mock_sdap_options_ldap(tmp_ctx, test_ctx->tctx->dom,
                                  test_ctx->tctx->confdb,
                                  test_ctx->tctx->conf_dom_path);
    assert_non_null(opts);
    first_base = opts->sdom->group_search_bases[0];
    assert_non_null(first_base);
    opts->sdom->group_search_bases = talloc_array(opts->sdom,
                                                   struct sdap_search_base *,
                                                   3);
    assert_non_null(opts->sdom->group_search_bases);
    opts->sdom->group_search_bases[0] = first_base;
    opts->sdom->group_search_bases[1] = first_base;
    opts->sdom->group_search_bases[2] = NULL;

    base_one_groups[0] = batch_group_with_sid(tmp_ctx, requested[0]);
    base_one_groups[1] = batch_group_with_sid(tmp_ctx, requested[1]);
    base_two_groups[0] = batch_group_with_sid(tmp_ctx, requested[0]);

    will_return(sdap_get_and_parse_generic_recv_ex, (size_t) 2);
    will_return(sdap_get_and_parse_generic_recv_ex, base_one_groups);
    will_return(sdap_get_and_parse_generic_recv_ex, false);
    will_return(sdap_get_and_parse_generic_recv_ex, EOK);
    will_return(sdap_get_and_parse_generic_recv_ex, (size_t) 1);
    will_return(sdap_get_and_parse_generic_recv_ex, base_two_groups);
    will_return(sdap_get_and_parse_generic_recv_ex, false);
    will_return(sdap_get_and_parse_generic_recv_ex, EOK);

    sh = mock_sdap_handle(tmp_ctx);
    assert_non_null(sh);
    req = sdap_get_groups_send_ex(tmp_ctx, test_ctx->tctx->ev, opts->sdom,
                               opts, sh, NULL, "(objectClass=group)", 30,
                               SDAP_LOOKUP_BATCH, true, requested, 2);
    assert_non_null(req);
    while (tevent_req_is_in_progress(req)) {
        tevent_loop_once(test_ctx->tctx->ev);
    }

    ret = sdap_get_groups_recv_ex(req, NULL, NULL, &batch_fallback, NULL);
    assert_int_equal(ret, ENOENT);
    assert_true(batch_fallback);
    ret = sysdb_search_group_by_sid_str(tmp_ctx, test_ctx->tctx->dom,
                                        requested[0], NULL, &msg);
    assert_int_equal(ret, ENOENT);
    ret = sysdb_search_group_by_sid_str(tmp_ctx, test_ctx->tctx->dom,
                                        requested[1], NULL, &msg);
    assert_int_equal(ret, ENOENT);

    talloc_free(tmp_ctx);
}

static void test_group_sid_batch_out_of_domain_fallback(void **state)
{
    struct test_sdap_initgr_ctx *test_ctx;
    TALLOC_CTX *tmp_ctx;
    struct sss_domain_info *trusted_domain;
    struct sdap_domain *trusted_sdom;
    struct sdap_options *opts;
    struct sdap_handle *sh;
    struct tevent_req *req;
    struct sysdb_attrs *raw[1];
    struct ldb_message *msg = NULL;
    const char *requested[] = { "S-1-5-21-1" };
    bool batch_fallback = false;
    errno_t ret;

    test_ctx = talloc_get_type(*state, struct test_sdap_initgr_ctx);
    assert_non_null(test_ctx);
    tmp_ctx = talloc_new(test_ctx);
    assert_non_null(tmp_ctx);

    trusted_domain = test_ctx->tctx->dom->next;
    assert_non_null(trusted_domain);
    opts = mock_sdap_options_ldap(tmp_ctx, test_ctx->tctx->dom,
                                  test_ctx->tctx->confdb,
                                  test_ctx->tctx->conf_dom_path);
    assert_non_null(opts);
    ret = sdap_domain_add(opts, trusted_domain, &trusted_sdom);
    assert_int_equal(ret, EOK);

    trusted_sdom->group_search_bases = talloc_array(
                                        trusted_sdom,
                                        struct sdap_search_base *, 2);
    assert_non_null(trusted_sdom->group_search_bases);
    trusted_sdom->group_search_bases[1] = NULL;
    ret = sdap_create_search_base(trusted_sdom,
                                  sysdb_ctx_get_ldb(test_ctx->tctx->dom->sysdb),
                                  object_bases[1], LDAP_SCOPE_SUBTREE, NULL,
                                  &trusted_sdom->group_search_bases[0]);
    assert_int_equal(ret, EOK);

    raw[0] = mock_sysdb_group_rfc2307bis(tmp_ctx, object_bases[1],
                                         434340, "batch-trusted", NULL);
    assert_non_null(raw[0]);
    ret = sysdb_attrs_add_string(raw[0], SYSDB_SID, requested[0]);
    assert_int_equal(ret, EOK);

    will_return(sdap_get_and_parse_generic_recv_ex, (size_t) 1);
    will_return(sdap_get_and_parse_generic_recv_ex, raw);
    will_return(sdap_get_and_parse_generic_recv_ex, false);
    will_return(sdap_get_and_parse_generic_recv_ex, EOK);

    sh = mock_sdap_handle(tmp_ctx);
    assert_non_null(sh);
    req = sdap_get_groups_send_ex(tmp_ctx, test_ctx->tctx->ev, opts->sdom,
                                  opts, sh, NULL, "(objectClass=group)", 30,
                                  SDAP_LOOKUP_BATCH, true, requested, 1);
    assert_non_null(req);
    while (tevent_req_is_in_progress(req)) {
        tevent_loop_once(test_ctx->tctx->ev);
    }

    ret = sdap_get_groups_recv_ex(req, NULL, NULL, &batch_fallback, NULL);
    assert_int_equal(ret, ENOENT);
    assert_true(batch_fallback);
    ret = sysdb_search_group_by_sid_str(tmp_ctx, test_ctx->tctx->dom,
                                        requested[0], NULL, &msg);
    assert_int_equal(ret, ENOENT);

    talloc_free(tmp_ctx);
}

static void test_group_sid_batch_collision_order(void **state)
{
    struct test_sdap_initgr_ctx *test_ctx;
    TALLOC_CTX *tmp_ctx;
    struct sdap_options *opts;
    struct sdap_id_ctx *id_ctx;
    struct sdap_idmap_ctx *idmap_ctx;
    struct be_ctx *be_ctx;
    struct sdap_handle *sh;
    struct tevent_req *req;
    struct sysdb_attrs *raw[2];
    struct ldb_message *msg = NULL;
    const char *requested[] = { "S-1-5-21-1", "S-1-5-21-2" };
    const char *duplicate_requested[] = {
        "S-1-5-21-1", "S-1-5-21-2", "S-1-5-21-1"
    };
    char *old_domain_id;
    bool batch_fallback;
    errno_t ret;

    test_ctx = talloc_get_type(*state, struct test_sdap_initgr_ctx);
    assert_non_null(test_ctx);
    tmp_ctx = talloc_new(test_ctx);
    assert_non_null(tmp_ctx);

    old_domain_id = test_ctx->tctx->dom->domain_id;
    test_ctx->tctx->dom->domain_id = discard_const("S-1-5-21-1-2-3");

    opts = mock_sdap_options_ldap(tmp_ctx, test_ctx->tctx->dom,
                                  test_ctx->tctx->confdb,
                                  test_ctx->tctx->conf_dom_path);
    assert_non_null(opts);

    be_ctx = talloc_zero(tmp_ctx, struct be_ctx);
    assert_non_null(be_ctx);
    be_ctx->cdb = test_ctx->tctx->confdb;
    be_ctx->ev = test_ctx->tctx->ev;
    be_ctx->domain = test_ctx->tctx->dom;
    be_ctx->conf_path = test_ctx->tctx->conf_dom_path;
    id_ctx = mock_sdap_id_ctx(tmp_ctx, be_ctx, opts);
    assert_non_null(id_ctx);
    ret = sdap_idmap_init(tmp_ctx, id_ctx, &idmap_ctx);
    assert_int_equal(ret, EOK);
    opts->idmap_ctx = idmap_ctx;

    raw[0] = mock_sysdb_group_rfc2307bis(tmp_ctx, object_bases[0],
                                         424242, "batch-b", NULL);
    assert_non_null(raw[0]);
    ret = sysdb_attrs_add_string(raw[0], SYSDB_SID, requested[1]);
    assert_int_equal(ret, EOK);
    raw[1] = mock_sysdb_group_rfc2307bis(tmp_ctx, object_bases[0],
                                         424242, "batch-a", NULL);
    assert_non_null(raw[1]);
    ret = sysdb_attrs_add_string(raw[1], SYSDB_SID, requested[0]);
    assert_int_equal(ret, EOK);

    sh = mock_sdap_handle(tmp_ctx);
    assert_non_null(sh);

    /* Repeated SIDs must replay singles rather than reuse mutable attrs. */
    will_return(sdap_get_and_parse_generic_recv_ex, (size_t) 2);
    will_return(sdap_get_and_parse_generic_recv_ex, raw);
    will_return(sdap_get_and_parse_generic_recv_ex, false);
    will_return(sdap_get_and_parse_generic_recv_ex, EOK);
    req = sdap_get_groups_send_ex(tmp_ctx, test_ctx->tctx->ev, opts->sdom,
                               opts, sh, NULL, "(objectClass=group)", 30,
                               SDAP_LOOKUP_BATCH, true,
                               duplicate_requested, 3);
    assert_non_null(req);
    while (tevent_req_is_in_progress(req)) {
        tevent_loop_once(test_ctx->tctx->ev);
    }
    batch_fallback = false;
    ret = sdap_get_groups_recv_ex(req, NULL, NULL, &batch_fallback, NULL);
    assert_int_equal(ret, ENOENT);
    assert_true(batch_fallback);

    ret = sysdb_search_group_by_sid_str(tmp_ctx, test_ctx->tctx->dom,
                                        requested[0], NULL, &msg);
    assert_int_equal(ret, ENOENT);
    ret = sysdb_search_group_by_sid_str(tmp_ctx, test_ctx->tctx->dom,
                                        requested[1], NULL, &msg);
    assert_int_equal(ret, ENOENT);

    /* LDAP returned B,A. Saving in requested A,B order must make B win the
     * same-GID collision, exactly as the original serial lookups do. */
    will_return(sdap_get_and_parse_generic_recv_ex, (size_t) 2);
    will_return(sdap_get_and_parse_generic_recv_ex, raw);
    will_return(sdap_get_and_parse_generic_recv_ex, false);
    will_return(sdap_get_and_parse_generic_recv_ex, EOK);
    req = sdap_get_groups_send_ex(tmp_ctx, test_ctx->tctx->ev, opts->sdom,
                               opts, sh, NULL, "(objectClass=group)", 30,
                               SDAP_LOOKUP_BATCH, true, requested, 2);
    assert_non_null(req);
    while (tevent_req_is_in_progress(req)) {
        tevent_loop_once(test_ctx->tctx->ev);
    }
    batch_fallback = true;
    ret = sdap_get_groups_recv_ex(req, NULL, NULL, &batch_fallback, NULL);
    assert_int_equal(ret, EOK);
    assert_false(batch_fallback);

    ret = sysdb_search_group_by_sid_str(tmp_ctx, test_ctx->tctx->dom,
                                        requested[0], NULL, &msg);
    assert_int_equal(ret, ENOENT);
    ret = sysdb_search_group_by_sid_str(tmp_ctx, test_ctx->tctx->dom,
                                        requested[1], NULL, &msg);
    assert_int_equal(ret, EOK);

    test_ctx->tctx->dom->domain_id = old_domain_id;
    talloc_free(tmp_ctx);
}

static void test_group_sid_batch_save_enoent_replays_suffix(void **state)
{
    struct test_sdap_initgr_ctx *test_ctx;
    TALLOC_CTX *tmp_ctx;
    struct sdap_options *opts;
    struct sdap_id_ctx *id_ctx;
    struct sdap_idmap_ctx *idmap_ctx;
    struct be_ctx *be_ctx;
    struct sdap_handle *sh;
    struct tevent_req *req;
    struct sysdb_attrs *raw[2];
    struct ldb_message *msg = NULL;
    const char *requested[] = {
        "S-1-5-21-1-2-3-1011", "S-1-5-21-1-2-3-1012"
    };
    char *old_domain_id;
    bool batch_fallback = true;
    size_t batch_fallback_start = 99;
    errno_t ret;

    test_ctx = talloc_get_type(*state, struct test_sdap_initgr_ctx);
    assert_non_null(test_ctx);
    tmp_ctx = talloc_new(test_ctx);
    assert_non_null(tmp_ctx);

    old_domain_id = test_ctx->tctx->dom->domain_id;
    test_ctx->tctx->dom->domain_id = NULL;

    opts = mock_sdap_options_ldap(tmp_ctx, test_ctx->tctx->dom,
                                  test_ctx->tctx->confdb,
                                  test_ctx->tctx->conf_dom_path);
    assert_non_null(opts);
    opts->schema_type = SDAP_SCHEMA_AD;
    ret = dp_opt_set_bool(opts->basic, SDAP_ID_MAPPING, false);
    assert_int_equal(ret, EOK);

    be_ctx = talloc_zero(tmp_ctx, struct be_ctx);
    assert_non_null(be_ctx);
    be_ctx->cdb = test_ctx->tctx->confdb;
    be_ctx->ev = test_ctx->tctx->ev;
    be_ctx->domain = test_ctx->tctx->dom;
    be_ctx->conf_path = test_ctx->tctx->conf_dom_path;
    id_ctx = mock_sdap_id_ctx(tmp_ctx, be_ctx, opts);
    assert_non_null(id_ctx);
    ret = sdap_idmap_init(tmp_ctx, id_ctx, &idmap_ctx);
    assert_int_equal(ret, EOK);
    opts->idmap_ctx = idmap_ctx;

    raw[0] = mock_sysdb_group_rfc2307bis(tmp_ctx, object_bases[0],
                                         4341, "batch-valid", NULL);
    assert_non_null(raw[0]);
    ret = sysdb_attrs_add_string(raw[0], SYSDB_SID, requested[0]);
    assert_int_equal(ret, EOK);
    ret = sysdb_attrs_add_string(raw[0], SYSDB_GROUP_TYPE, "-2147483646");
    assert_int_equal(ret, EOK);

    raw[1] = mock_sysdb_group_rfc2307bis(tmp_ctx, object_bases[0],
                                         4342, "batch-malformed", NULL);
    assert_non_null(raw[1]);
    ret = sysdb_attrs_add_string(raw[1], SYSDB_SID, requested[1]);
    assert_int_equal(ret, EOK);
    /* Missing SYSDB_GROUP_TYPE makes the second AD save return ENOENT. */

    will_return(sdap_get_and_parse_generic_recv_ex, (size_t) 2);
    will_return(sdap_get_and_parse_generic_recv_ex, raw);
    will_return(sdap_get_and_parse_generic_recv_ex, false);
    will_return(sdap_get_and_parse_generic_recv_ex, EOK);

    sh = mock_sdap_handle(tmp_ctx);
    assert_non_null(sh);
    req = sdap_get_groups_send_ex(tmp_ctx, test_ctx->tctx->ev, opts->sdom,
                                  opts, sh, NULL, "(objectClass=group)", 30,
                                  SDAP_LOOKUP_BATCH, true, requested, 2);
    assert_non_null(req);
    while (tevent_req_is_in_progress(req)) {
        tevent_loop_once(test_ctx->tctx->ev);
    }

    ret = sdap_get_groups_recv_ex(req, NULL, NULL, &batch_fallback,
                                  &batch_fallback_start);
    assert_int_equal(ret, ENOENT);
    assert_true(batch_fallback);
    assert_int_equal(batch_fallback_start, 1);
    ret = sysdb_search_group_by_sid_str(tmp_ctx, test_ctx->tctx->dom,
                                        requested[0], NULL, &msg);
    assert_int_equal(ret, EOK);
    ret = sysdb_search_group_by_sid_str(tmp_ctx, test_ctx->tctx->dom,
                                        requested[1], NULL, &msg);
    assert_int_equal(ret, ENOENT);

    test_ctx->tctx->dom->domain_id = old_domain_id;
    talloc_free(tmp_ctx);
}

static void test_group_sid_batch_search_error_fallback(void **state)
{
    struct test_sdap_initgr_ctx *test_ctx;
    TALLOC_CTX *tmp_ctx;
    struct sdap_options *opts;
    struct sdap_handle *sh;
    struct tevent_req *req;
    const char *requested[] = { "S-1-5-21-1", "S-1-5-21-2" };
    const struct {
        errno_t error;
        bool fallback;
    } cases[] = {
        { ERR_INVALID_FILTER, true },
        { ENOTSUP, true },
        { EIO, true },
        { ETIMEDOUT, true },
        { EINVAL, true },
        { ERANGE, true },
        { EAGAIN, false },
        { ERR_OFFLINE, false },
        { ECANCELED, false },
        { ENOMEM, false },
    };
    bool batch_fallback;
    errno_t ret;

    test_ctx = talloc_get_type(*state, struct test_sdap_initgr_ctx);
    assert_non_null(test_ctx);
    tmp_ctx = talloc_new(test_ctx);
    assert_non_null(tmp_ctx);

    opts = mock_sdap_options_ldap(tmp_ctx, test_ctx->tctx->dom,
                                  test_ctx->tctx->confdb,
                                  test_ctx->tctx->conf_dom_path);
    assert_non_null(opts);
    sh = mock_sdap_handle(tmp_ctx);
    assert_non_null(sh);

    req = sdap_get_groups_send_ex(tmp_ctx, test_ctx->tctx->ev, opts->sdom,
                                  opts, sh, NULL, "(objectClass=group)", 30,
                                  SDAP_LOOKUP_BATCH, false, requested, 2);
    assert_non_null(req);
    while (tevent_req_is_in_progress(req)) {
        tevent_loop_once(test_ctx->tctx->ev);
    }
    batch_fallback = true;
    ret = sdap_get_groups_recv_ex(req, NULL, NULL, &batch_fallback, NULL);
    assert_int_equal(ret, EINVAL);
    assert_false(batch_fallback);

    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        will_return(sdap_get_and_parse_generic_recv_ex, (size_t) 0);
        will_return(sdap_get_and_parse_generic_recv_ex, NULL);
        will_return(sdap_get_and_parse_generic_recv_ex, false);
        will_return(sdap_get_and_parse_generic_recv_ex, cases[i].error);

        req = sdap_get_groups_send_ex(tmp_ctx, test_ctx->tctx->ev, opts->sdom,
                                   opts, sh, NULL, "(objectClass=group)", 30,
                                   SDAP_LOOKUP_BATCH, true, requested, 2);
        assert_non_null(req);
        while (tevent_req_is_in_progress(req)) {
            tevent_loop_once(test_ctx->tctx->ev);
        }

        batch_fallback = !cases[i].fallback;
        ret = sdap_get_groups_recv_ex(req, NULL, NULL, &batch_fallback,
                                      NULL);
        assert_int_equal(ret, cases[i].error);
        assert_int_equal(batch_fallback, cases[i].fallback);
    }

    talloc_free(tmp_ctx);
}

static void test_group_sid_batch_resolver_suffix_fallback(void **state)
{
    struct test_sdap_initgr_ctx *test_ctx;
    TALLOC_CTX *tmp_ctx;
    struct sss_domain_info *domain;
    struct sdap_options *opts;
    struct tevent_req *req;
    char *sids[] = {
        discard_const("S-1-5-21-1-2-3-1001"),
        discard_const("S-1-5-21-1-2-3-1002"),
        discard_const("S-1-5-21-1-2-3-1003"),
        NULL
    };
    char *old_provider;
    char *old_domain_id;
    enum sss_domain_mpg_mode old_mpg_mode;
    errno_t ret;

    test_ctx = talloc_get_type(*state, struct test_sdap_initgr_ctx);
    assert_non_null(test_ctx);
    tmp_ctx = talloc_new(test_ctx);
    assert_non_null(tmp_ctx);
    domain = test_ctx->tctx->dom;

    old_provider = domain->provider;
    old_domain_id = domain->domain_id;
    old_mpg_mode = domain->mpg_mode;
    domain->provider = discard_const("ad");
    domain->domain_id = discard_const("S-1-5-21-1-2-3");
    domain->mpg_mode = MPG_ENABLED;

    opts = mock_sdap_options_ldap(tmp_ctx, domain, test_ctx->tctx->confdb,
                                  test_ctx->tctx->conf_dom_path);
    assert_non_null(opts);

    mock_groups_reset(true, 1);
    req = sdap_ad_resolve_sids_send(tmp_ctx, test_ctx->tctx->ev,
                                    NULL, NULL, opts, domain, sids);
    assert_non_null(req);
    while (tevent_req_is_in_progress(req)) {
        tevent_loop_once(test_ctx->tctx->ev);
    }
    ret = sdap_ad_resolve_sids_recv(req);
    assert_int_equal(ret, EOK);
    assert_int_equal(mock_batch_calls, 1);
    assert_int_equal(mock_single_calls, 2);
    assert_string_equal(mock_single_sids[0], sids[1]);
    assert_string_equal(mock_single_sids[1], sids[2]);
    for (size_t i = 0; i < mock_single_calls; i++) {
        assert_int_equal(mock_single_filter_types[i], BE_FILTER_SECID);
        assert_false(mock_single_noexist_delete[i]);
        assert_true(mock_single_no_members[i]);
        assert_false(mock_single_set_non_posix[i]);
        assert_true(mock_single_mpg[i]);
    }

    mock_groups_reset(false, 0);
    req = sdap_ad_resolve_sids_send(tmp_ctx, test_ctx->tctx->ev,
                                    NULL, NULL, opts, domain, sids);
    assert_non_null(req);
    while (tevent_req_is_in_progress(req)) {
        tevent_loop_once(test_ctx->tctx->ev);
    }
    ret = sdap_ad_resolve_sids_recv(req);
    assert_int_equal(ret, EOK);
    assert_int_equal(mock_batch_calls, 1);
    assert_int_equal(mock_single_calls, 0);

    domain->provider = old_provider;
    domain->domain_id = old_domain_id;
    domain->mpg_mode = old_mpg_mode;
    talloc_free(tmp_ctx);
}

static void test_group_sid_batches_by_domain(void **state)
{
    struct test_sdap_initgr_ctx *test_ctx;
    TALLOC_CTX *tmp_ctx;
    struct sss_domain_info *domain;
    struct sss_domain_info *trusted_domain;
    struct sdap_ad_sid_domain_batch *domain_batches;
    char *old_provider;
    char *old_domain_id;
    char *old_trusted_domain_id;
    char *empty_sids[] = { NULL };
    char **sids;
    size_t i;
    size_t input_index;
    errno_t ret;

    test_ctx = talloc_get_type(*state, struct test_sdap_initgr_ctx);
    assert_non_null(test_ctx);
    tmp_ctx = talloc_new(test_ctx);
    assert_non_null(tmp_ctx);

    domain = test_ctx->tctx->dom;
    trusted_domain = domain->next;
    assert_non_null(trusted_domain);

    old_provider = domain->provider;
    old_domain_id = domain->domain_id;
    old_trusted_domain_id = trusted_domain->domain_id;

    domain->provider = NULL;
    ret = sdap_ad_resolve_sids_build_batches(tmp_ctx, domain, NULL,
                                              &domain_batches);
    assert_int_equal(ret, EOK);
    assert_null(domain_batches);
    ret = sdap_ad_resolve_sids_build_batches(tmp_ctx, domain, empty_sids,
                                              &domain_batches);
    assert_int_equal(ret, EOK);
    assert_null(domain_batches);

    domain->provider = discard_const("ad");
    domain->domain_id = talloc_strdup(tmp_ctx, "S-1-5-21-1-2-1");
    assert_non_null(domain->domain_id);
    trusted_domain->domain_id = talloc_strdup(tmp_ctx,
                                              "S-1-5-21-1-2-2");
    assert_non_null(trusted_domain->domain_id);

    sids = talloc_zero_array(tmp_ctx, char *, 105);
    assert_non_null(sids);

    input_index = 0;
    sids[input_index++] = talloc_asprintf(sids, "%s-%zu",
                                          domain->domain_id, (size_t) 1000);
    sids[input_index++] = talloc_asprintf(sids, "%s-%zu",
                                          trusted_domain->domain_id,
                                          (size_t) 2000);
    for (i = 1; i < 101; i++) {
        sids[input_index++] = talloc_asprintf(sids, "%s-%zu",
                                              domain->domain_id, 1000 + i);
    }
    sids[input_index++] = talloc_strdup(sids, "S-1-5-21-9-9-9-9999");
    sids[input_index++] = talloc_asprintf(sids, "%s-%zu",
                                          trusted_domain->domain_id,
                                          (size_t) 2000);
    assert_int_equal(input_index, 104);
    assert_null(sids[input_index]);

    ret = sdap_ad_resolve_sids_build_batches(tmp_ctx, domain, sids,
                                              &domain_batches);
    assert_int_equal(ret, EOK);
    assert_non_null(domain_batches);
    assert_ptr_equal(domain_batches->domain, domain);
    assert_int_equal(domain_batches->num_sids, 1);
    assert_int_equal(domain_batches->sids_capacity, 16);

    domain_batches = domain_batches->next;
    assert_non_null(domain_batches);
    assert_ptr_equal(domain_batches->domain, trusted_domain);
    assert_int_equal(domain_batches->num_sids, 1);
    assert_int_equal(domain_batches->sids_capacity, 16);
    assert_string_equal(domain_batches->sids[0], sids[1]);

    domain_batches = domain_batches->next;
    assert_non_null(domain_batches);
    assert_ptr_equal(domain_batches->domain, domain);
    assert_int_equal(domain_batches->num_sids, SDAP_GROUP_SIDS_PER_BATCH);
    assert_int_equal(domain_batches->sids_capacity, 64);
    assert_string_equal(domain_batches->sids[0], sids[2]);
    assert_string_equal(domain_batches->sids[49], sids[51]);

    domain_batches = domain_batches->next;
    assert_non_null(domain_batches);
    assert_ptr_equal(domain_batches->domain, domain);
    assert_int_equal(domain_batches->num_sids, SDAP_GROUP_SIDS_PER_BATCH);
    assert_int_equal(domain_batches->sids_capacity, 64);
    assert_string_equal(domain_batches->sids[0], sids[52]);
    assert_string_equal(domain_batches->sids[49], sids[101]);

    domain_batches = domain_batches->next;
    assert_non_null(domain_batches);
    assert_ptr_equal(domain_batches->domain, trusted_domain);
    assert_int_equal(domain_batches->num_sids, 1);
    assert_int_equal(domain_batches->sids_capacity, 16);
    assert_string_equal(domain_batches->sids[0], sids[103]);
    assert_null(domain_batches->next);

    domain->provider = old_provider;
    domain->domain_id = old_domain_id;
    trusted_domain->domain_id = old_trusted_domain_id;
    talloc_free(tmp_ctx);
}

int main(int argc, const char *argv[])
{
    int rv;
    poptContext pc;
    int opt;
    struct poptOption long_options[] = {
        POPT_AUTOHELP
        SSSD_DEBUG_OPTS
        POPT_TABLEEND
    };

    const struct CMUnitTest tests[] = {
        cmocka_unit_test_setup_teardown(test_user_is_on_batch,
                                        test_sdap_initgr_setup_multi_domains,
                                        test_sdap_initgr_teardown),
        cmocka_unit_test_setup_teardown(test_user_is_from_subdomain,
                                        test_sdap_initgr_setup_one_domain,
                                        test_sdap_initgr_teardown),
        cmocka_unit_test_setup_teardown(test_user_is_from_another_domain,
                                        test_sdap_initgr_setup_other_multi_domains,
                                        test_sdap_initgr_teardown),
        cmocka_unit_test_setup_teardown(test_group_sid_batch_filter,
                                        test_sdap_initgr_setup_one_domain,
                                        test_sdap_initgr_teardown),
        cmocka_unit_test_setup_teardown(test_group_sid_batch_order,
                                        test_sdap_initgr_setup_one_domain,
                                        test_sdap_initgr_teardown),
        cmocka_unit_test_setup_teardown(test_group_sid_batch_partial_fallback,
                                        test_sdap_initgr_setup_one_domain,
                                        test_sdap_initgr_teardown),
        cmocka_unit_test_setup_teardown(
                                        test_group_sid_batch_duplicate_raw_fallback,
                                        test_sdap_initgr_setup_one_domain,
                                        test_sdap_initgr_teardown),
        cmocka_unit_test_setup_teardown(
                                test_group_sid_batch_out_of_domain_fallback,
                                test_sdap_initgr_setup_multi_domains,
                                test_sdap_initgr_teardown),
        cmocka_unit_test_setup_teardown(test_group_sid_batch_collision_order,
                                        test_sdap_initgr_setup_one_domain,
                                        test_sdap_initgr_teardown),
        cmocka_unit_test_setup_teardown(
                                test_group_sid_batch_save_enoent_replays_suffix,
                                test_sdap_initgr_setup_one_domain,
                                test_sdap_initgr_teardown),
        cmocka_unit_test_setup_teardown(
                                        test_group_sid_batch_search_error_fallback,
                                        test_sdap_initgr_setup_one_domain,
                                        test_sdap_initgr_teardown),
        cmocka_unit_test_setup_teardown(
                                    test_group_sid_batch_resolver_suffix_fallback,
                                    test_sdap_initgr_setup_one_domain,
                                    test_sdap_initgr_teardown),
        cmocka_unit_test_setup_teardown(test_group_sid_batches_by_domain,
                                        test_sdap_initgr_setup_multi_domains,
                                        test_sdap_initgr_teardown),
    };

    /* Set debug level to invalid value so we can decide if -d 0 was used. */
    debug_level = SSSDBG_INVALID;

    pc = poptGetContext(argv[0], argc, argv, long_options, 0);
    while((opt = poptGetNextOpt(pc)) != -1) {
        switch(opt) {
        default:
            fprintf(stderr, "\nInvalid option %s: %s\n\n",
                    poptBadOption(pc, 0), poptStrerror(opt));
            poptPrintUsage(pc, stderr, 0);
            return 1;
        }
    }
    poptFreeContext(pc);

    DEBUG_CLI_INIT(debug_level);

    /* Even though normally the tests should clean up after themselves
     * they might not after a failed run. Remove the old DB to be sure */
    tests_set_cwd();

    test_multidom_suite_cleanup(TESTS_PATH, TEST_CONF_DB, domains);
    test_dom_suite_setup(TESTS_PATH);

    rv = cmocka_run_group_tests(tests, NULL, NULL);
    if (rv == 0) {
        test_multidom_suite_cleanup(TESTS_PATH, TEST_CONF_DB, domains);
    }

    return rv;
}
