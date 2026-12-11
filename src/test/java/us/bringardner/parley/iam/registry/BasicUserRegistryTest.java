/**
 * <PRE>
 *
 * Copyright 2026 <A href="http://bringardner.us/tony">Tony Bringardner</A>
 *
 *
 *   Licensed under the Apache License, Version 2.0 (the "License");
 *   you may not use this file except in compliance with the License.
 *   You may obtain a copy of the License at
 *
 *       <A href="http://www.apache.org/licenses/LICENSE-2.0">http://www.apache.org/licenses/LICENSE-2.0</A>
 *
 *   Unless required by applicable law or agreed to in writing, software
 *   distributed under the License is distributed on an "AS IS" BASIS,
 *   WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 *   See the License for the specific language governing permissions and
 *   limitations under the License.
 *  </PRE>
 *
 *
 *	@author Tony Bringardner
 *
 *
 */
package us.bringardner.parley.iam.registry;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.Set;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.function.Executable;

import us.bringardner.parley.iam.AuthenticationResult;
import us.bringardner.parley.iam.AuthorizationResult;
import us.bringardner.parley.iam.Credential;
import us.bringardner.parley.iam.EntityId;
import us.bringardner.parley.iam.ParleyPermission;
import us.bringardner.parley.iam.ParleyPrincipal;
import us.bringardner.parley.iam.PrincipalChanges;
import us.bringardner.parley.iam.ProtectedResource;
import us.bringardner.parley.iam.Requester;
import us.bringardner.parley.iam.StoredCredential;
import us.bringardner.parley.iam.StoredCredentialType;
import us.bringardner.parley.iam.UserRegistry;
import us.bringardner.parley.iam.credential.PasswordCredential;
import us.bringardner.parley.iam.credential.TokenCredential;
import us.bringardner.parley.iam.permission.BasicParleyPermission;
import us.bringardner.parley.iam.permission.StandardPermissions;
import us.bringardner.parley.iam.principal.BasicParleyPrincipal;

class BasicUserRegistryTest {

    private final ParleyPrincipal tony = BasicParleyPrincipal.user(EntityId.random(), "tony@bringardner.us");
    private final ParleyPrincipal sales = BasicParleyPrincipal.group(EntityId.random(), "sales");
    private final ParleyPrincipal staff = BasicParleyPrincipal.group(EntityId.random(), "staff");
    private final Requester connected = Requester.connected(null, 143, true, Requester.Transport.TCP, "imap");

    private BasicUserRegistry registry;

    @BeforeEach
    void setUp() {
        registry = new BasicUserRegistry(1000); // fewer iterations than the default, to keep the tests quick
        registry.addPrincipal(tony);
        registry.addPrincipal(sales);
        registry.addPrincipal(staff);
        registry.setPassword(tony.getId(), "secret".toCharArray());
    }

    private AuthenticationResult login(String user, String password) {
        return registry.authenticate(new PasswordCredential(user, password.toCharArray(), connected));
    }

    @Test
    void rightPasswordLogsIn() {
        AuthenticationResult result = login("tony@bringardner.us", "secret");
        assertEquals(AuthenticationResult.Status.AUTHENTICATED, result.getStatus());
        assertSame(tony, result.getPrincipal());
        assertEquals(BasicUserRegistry.PASSWORD_METHOD, result.getMethod());
    }

    @Test
    void nameIgnoresCase() {
        assertEquals(AuthenticationResult.Status.AUTHENTICATED, login("Tony@Bringardner.US", "secret").getStatus());
    }

    @Test
    void wrongPasswordIsRefused() {
        assertEquals(AuthenticationResult.Status.REFUSED, login("tony@bringardner.us", "guess").getStatus());
    }

    @Test
    void unknownUserIsRefused() {
        assertEquals(AuthenticationResult.Status.REFUSED, login("nobody", "secret").getStatus());
    }

    @Test
    void aGroupCantLogIn() {
        assertThrows(IllegalArgumentException.class, new Executable() {
            @Override
            public void execute() {
                registry.setPassword(sales.getId(), "secret".toCharArray());
            }
        });
        assertEquals(AuthenticationResult.Status.REFUSED, login("sales", "secret").getStatus());
    }

    @Test
    void findUserLeavesGroupsOut() throws Exception {
        assertSame(tony, registry.findUser("Tony@Bringardner.US"), "any name it goes by");
        assertSame(sales, registry.findPrincipal("sales"), "findPrincipal finds a group");
        assertNull(registry.findUser("sales"), "findUser doesn't");
        assertNull(registry.findUser("nobody"));
    }

    @Test
    void otherCredentialsAreUnsupported() {
        TokenCredential token = new TokenCredential("abc", connected);
        assertEquals(AuthenticationResult.Status.UNSUPPORTED, registry.authenticate(token).getStatus());
        assertTrue(registry.supports(PasswordCredential.class, null));
        assertFalse(registry.supports(TokenCredential.class, null));
    }

    @Test
    void nestedGroupsAreFoundAndLoopsStop() throws Exception {
        registry.addMember(sales.getId(), tony.getId());
        registry.addMember(staff.getId(), sales.getId());
        registry.addMember(sales.getId(), staff.getId()); // a loop: sales in staff, staff in sales
        Set<ParleyPrincipal> groups = registry.findGroups(tony);
        assertEquals(2, groups.size());
        assertTrue(groups.contains(sales));
        assertTrue(groups.contains(staff));
    }

    @Test
    void anIdIsNeverReused() {
        registry.removePrincipal(tony.getId());
        final ParleyPrincipal again = BasicParleyPrincipal.user(tony.getId(), "someone-else");
        assertThrows(IllegalArgumentException.class, new Executable() {
            @Override
            public void execute() {
                registry.addPrincipal(again);
            }
        });
    }

    @Test
    void aNameCanBeUsedAgainWithANewId() throws Exception {
        registry.removePrincipal(tony.getId());
        ParleyPrincipal newTony = BasicParleyPrincipal.user(EntityId.random(), "tony@bringardner.us");
        registry.addPrincipal(newTony);
        assertEquals(newTony.getId(), registry.findPrincipal("tony@bringardner.us").getId());
        assertEquals(AuthenticationResult.Status.REFUSED, login("tony@bringardner.us", "secret").getStatus());
    }

    @Test
    void twoPrincipalsCantShareAName() {
        final ParleyPrincipal twin = BasicParleyPrincipal.user(EntityId.random(), "TONY@bringardner.us");
        assertThrows(IllegalArgumentException.class, new Executable() {
            @Override
            public void execute() {
                registry.addPrincipal(twin);
            }
        });
    }

    @Test
    void revokeRemovesAGrant() throws Exception {
        ParleyPermission read = new BasicParleyPermission(StandardPermissions.READ, null);
        registry.grant(tony.getId(), read);
        assertEquals(1, registry.findPermissions(tony).size());
        assertTrue(registry.revoke(tony.getId(), new BasicParleyPermission("READ", null)));
        assertEquals(0, registry.findPermissions(tony).size());
    }

    @Test
    void removingAPrincipalRemovesItsGrantsAndMemberships() throws Exception {
        registry.addMember(sales.getId(), tony.getId());
        registry.grant(sales.getId(), new BasicParleyPermission(StandardPermissions.READ, null));
        registry.removePrincipal(sales.getId());
        assertNull(registry.findPrincipal("sales"));
        assertEquals(0, registry.findGroups(tony).size());
        assertEquals(0, registry.findPermissions(sales).size());
    }

    @Test
    void checkPermissionAnswersForThePrincipalAndItsGroups() throws Exception {
        ParleyPermission read = new BasicParleyPermission(StandardPermissions.READ, null);
        ParleyPermission write = new BasicParleyPermission(StandardPermissions.WRITE, null);
        Requester tonyIn = connected.loggedIn(AuthenticationResult.authenticated(tony, "password"));
        assertEquals(AuthorizationResult.Status.DENIED, registry.checkPermission(tonyIn, read, null).getStatus());

        registry.addMember(sales.getId(), tony.getId());
        registry.grant(sales.getId(), read);
        assertEquals(AuthorizationResult.Status.ALLOWED, registry.checkPermission(tonyIn, read, null).getStatus(), "through a group");
        assertEquals(AuthorizationResult.Status.DENIED, registry.checkPermission(tonyIn, write, null).getStatus());

        registry.grant(tony.getId(), write);
        assertEquals(AuthorizationResult.Status.ALLOWED, registry.checkPermission(tonyIn, write, null).getStatus(), "held directly");
        assertEquals(AuthorizationResult.Status.DENIED, registry.checkPermission(connected, read, null).getStatus(), "nobody logged in");
    }
    @Test
    void groupsAreManagedThroughTheRegistry() throws Exception {
        BasicUserRegistry groups = registry;
        ParleyPrincipal support = groups.createGroup("support");
        assertEquals(UserRegistry.Kind.GROUP, support.getKind());
        assertSame(support, registry.findPrincipal("Support"));
        assertEquals(0, registry.findMembers(support).size(), "a new group is empty");

        assertTrue(groups.addMember(support, tony));
        assertFalse(groups.addMember(support, tony), "already a member");
        assertTrue(groups.addMember(staff, support), "groups nest");
        assertEquals(Set.of(support, staff), registry.findGroups(tony), "directly and through support");
        assertEquals(Set.of(tony), registry.findMembers(support));
        assertEquals(Set.of(support), registry.findMembers(staff), "direct members only");

        assertTrue(groups.removeMember(support, tony));
        assertFalse(groups.removeMember(support, tony));
        assertEquals(0, registry.findGroups(tony).size());
        assertSame(support, registry.findPrincipal("support"), "an empty group stays");

        assertTrue(groups.deletePrincipal(support));
        assertFalse(groups.deletePrincipal(support));
        assertNull(registry.findPrincipal("support"));
        assertEquals(0, registry.findMembers(staff).size(), "a deleted group is in no group");
    }

    @Test
    void groupChangesThatCantWorkAreRefused() throws Exception {
        final BasicUserRegistry groups = registry;
        registry.addMember(staff.getId(), sales.getId());
        final ParleyPrincipal stranger = BasicParleyPrincipal.group(EntityId.random(), "stranger");
        assertRefused(new Executable() {
            @Override
            public void execute() throws Throwable {
                groups.createGroup("Tony@Bringardner.us");
            }
        }, "the name of a user");
        assertRefused(new Executable() {
            @Override
            public void execute() throws Throwable {
                groups.createGroup(" ");
            }
        }, "no name");
        assertRefused(new Executable() {
            @Override
            public void execute() throws Throwable {
                groups.addMember(tony, sales);
            }
        }, "a user isn't a group");
        assertRefused(new Executable() {
            @Override
            public void execute() throws Throwable {
                groups.addMember(stranger, tony);
            }
        }, "a group of another registry");
        assertRefused(new Executable() {
            @Override
            public void execute() throws Throwable {
                groups.addMember(sales, stranger);
            }
        }, "a member of another registry");
        assertRefused(new Executable() {
            @Override
            public void execute() throws Throwable {
                groups.addMember(sales, sales);
            }
        }, "itself");
        assertRefused(new Executable() {
            @Override
            public void execute() throws Throwable {
                groups.addMember(sales, staff);
            }
        }, "a loop: sales is in staff");
    }

    @Test
    void aRegistryWithoutGroupsFindsNone() throws Exception {
        UserRegistry plain = new UserRegistry() {
            @Override
            public boolean supports(Class<? extends Credential> kind, StoredCredentialType stored) {
                return false;
            }

            @Override
            public AuthenticationResult authenticate(Credential credential) {
                return AuthenticationResult.unsupported("none");
            }

            @Override
            public StoredCredential findStoredCredential(String user, StoredCredentialType type) {
                return null;
            }

            @Override
            public ParleyPrincipal findPrincipal(String name) {
                return null;
            }

            @Override
            public ParleyPrincipal findPrincipal(EntityId id) {
                return null;
            }

            @Override
            public java.util.Set<ParleyPrincipal> findByAttribute(String name, Object value) {
                return java.util.Collections.emptySet();
            }

            @Override
            public AuthorizationResult checkPermission(Requester requester, ParleyPermission needed, ProtectedResource resource) {
                return AuthorizationResult.denied("none");
            }
        };
        assertEquals(0, plain.findGroups(tony).size());
        assertEquals(0, plain.findMembers(sales).size());
        assertFalse(plain.canModify(tony));
        assertFalse(plain.apply(tony, new PrincipalChanges()));
    }

    @Test
    void principalsAreFoundByAttribute() throws Exception {
        BasicUserRegistry manager = registry;
        ParleyPrincipal jose = manager.createUser("jose@bringardner.us");
        ParleyPrincipal ana = manager.createUser("ana@bringardner.us");
        ParleyPrincipal crew = manager.createGroup("crew@bringardner.us");
        jose = manager.setAttribute(jose, "uid", "1000");
        ana = manager.setAttribute(ana, "uid", "1001");
        crew = manager.setAttribute(crew, "gid", "1000");

        assertEquals(java.util.Collections.singleton(jose), registry.findByAttribute("uid", "1000"));
        assertEquals(java.util.Collections.singleton(jose), registry.findByAttribute("uid", 1000L), "a number reads as its text");
        assertEquals(java.util.Collections.singleton(crew), registry.findByAttribute("gid", 1000), "groups are found too");
        assertEquals(0, registry.findByAttribute("uid", "2000").size());
        assertEquals(0, registry.findByAttribute("uid", "01000").size(), "not compared as numbers");
        assertEquals(0, registry.findByAttribute("uid", null).size());
        assertEquals(0, registry.findByAttribute("nothing", "1000").size());

        manager.setEnabled(jose, false);
        assertEquals(0, registry.findByAttribute("uid", "1000").size(), "a turned-off user is as if gone");
        manager.setEnabled(jose, true);
        manager.setAttribute(jose, "uid", null);
        assertEquals(0, registry.findByAttribute("uid", "1000").size(), "an attribute taken away");
        assertEquals(java.util.Collections.singleton(ana), registry.findByAttribute("uid", "1001"));
    }

    @Test
    void usersAreManagedLikeGroups() throws Exception {
        BasicUserRegistry manager = registry;
        ParleyPrincipal jose = manager.createUser("jose@bringardner.us");
        assertEquals(UserRegistry.Kind.USER, jose.getKind());
        assertEquals(AuthenticationResult.Status.REFUSED, login("jose@bringardner.us", "pw").getStatus(), "no password yet");

        manager.setPassword(jose, "pw".toCharArray());
        assertEquals(AuthenticationResult.Status.AUTHENTICATED, login("jose@bringardner.us", "pw").getStatus());
        assertTrue(manager.removePassword(jose));
        assertFalse(manager.removePassword(jose));
        assertEquals(AuthenticationResult.Status.REFUSED, login("jose@bringardner.us", "pw").getStatus());

        ParleyPrincipal changed = manager.setAttribute(jose, "maildrop", "jose");
        assertEquals("jose", changed.getAttribute("maildrop"));
        assertEquals("jose", registry.findPrincipal("jose@bringardner.us").getAttribute("maildrop"));
        assertEquals(jose, changed, "the same principal");
        ParleyPrincipal salesNow = manager.setAttribute(sales, "mailbox", "sales");
        assertEquals("sales", salesNow.getAttribute("mailbox"), "groups have attributes too");
        assertEquals(null, manager.setAttribute(jose, "maildrop", null).getAttribute("maildrop"));

        assertTrue(manager.deletePrincipal(jose));
        assertNull(registry.findPrincipal("jose@bringardner.us"));
        assertFalse(manager.deletePrincipal(jose));
    }

    @Test
    void aTurnedOffUserIsAsIfGone() throws Exception {
        BasicUserRegistry manager = registry;
        ParleyPermission read = new BasicParleyPermission(StandardPermissions.READ, null);
        registry.grant(tony.getId(), read);
        registry.addMember(sales.getId(), tony.getId());
        Requester tonyIn = connected.loggedIn(AuthenticationResult.authenticated(tony, "password"));

        manager.setEnabled(tony, false);
        assertFalse(manager.isEnabled(tony));
        assertTrue(manager.isEnabled(sales), "a group is always on");
        assertEquals(AuthenticationResult.Status.REFUSED, login("tony@bringardner.us", "secret").getStatus());
        assertEquals(AuthorizationResult.Status.DENIED, registry.checkPermission(tonyIn, read, null).getStatus(), "even a session from before");
        assertNull(registry.findPrincipal("tony@bringardner.us"));
        assertNull(registry.findPrincipal(tony.getId()));
        assertEquals(0, registry.findMembers(sales).size());
        assertEquals(0, registry.findGroups(tony).size());
        assertEquals(java.util.List.of(tony), manager.findPrincipals("tony", UserRegistry.Kind.USER, 0), "listed, so it can be turned on");
        assertEquals(Set.of(sales), manager.findDirectGroups(tony), "a management page still sees its groups");

        // changed while it is off: the servers still see none of it
        manager.addMember(staff, tony);
        manager.removeMember(sales, tony);
        assertEquals(Set.of(staff), manager.findDirectGroups(tony));
        assertEquals(0, registry.findGroups(tony).size());
        assertEquals(0, registry.findMembers(staff).size());

        manager.setEnabled(tony, true);
        assertEquals(AuthenticationResult.Status.AUTHENTICATED, login("tony@bringardner.us", "secret").getStatus());
        assertEquals(Set.of(staff), registry.findGroups(tony), "the groups changed while it was off count now");
    }

    @Test
    void findDirectGroupsLeavesOutTheGroupsOfGroups() throws Exception {
        BasicUserRegistry manager = registry;
        registry.addMember(sales.getId(), tony.getId());
        registry.addMember(staff.getId(), sales.getId());
        assertEquals(Set.of(sales), manager.findDirectGroups(tony), "not staff, which it is in through sales");
        assertEquals(Set.of(sales, staff), registry.findGroups(tony));
        assertEquals(Set.of(staff), manager.findDirectGroups(sales), "a group's own groups");
        assertEquals(0, manager.findDirectGroups(staff).size());
        final ParleyPrincipal stranger = BasicParleyPrincipal.user(EntityId.random(), "stranger");
        assertThrows(IllegalArgumentException.class, new Executable() {
            @Override
            public void execute() throws Throwable {
                manager.findDirectGroups(stranger);
            }
        });
    }

    @Test
    void principalsAreListedByName() throws Exception {
        BasicUserRegistry manager = registry;
        manager.createUser("Alice@bringardner.us");
        manager.createGroup("support");
        assertEquals(5, manager.findPrincipals(null, UserRegistry.Kind.ANY, 0).size());
        assertEquals(java.util.List.of("Alice@bringardner.us", "tony@bringardner.us"),
                names(manager.findPrincipals("", UserRegistry.Kind.USER, 0)), "sorted, case ignored");
        assertEquals(java.util.List.of("sales", "staff", "support"), names(manager.findPrincipals(null, UserRegistry.Kind.GROUP, 0)));
        assertEquals(java.util.List.of("staff"), names(manager.findPrincipals("ST", UserRegistry.Kind.ANY, 5)), "prefix, case ignored");
        assertEquals(java.util.List.of("sales"), names(manager.findPrincipals("s", UserRegistry.Kind.ANY, 1)), "the limit");
    }

    @Test
    void domainsAreFoundAsDomainsAndNeverAsUsers() throws Exception {
        ParleyPrincipal example = BasicParleyPrincipal.domain(EntityId.random(), "example.com");
        registry.addPrincipal(example);

        assertEquals(UserRegistry.Kind.DOMAIN, example.getKind());
        assertSame(example, registry.findDomain("EXAMPLE.com"), "case ignored");
        assertNull(registry.findDomain("tony@bringardner.us"), "a user is not a domain");
        assertNull(registry.findDomain("sales"), "a group is not a domain");
        assertNull(registry.findUser("example.com"), "a domain is not a user");
        assertSame(tony, registry.findUser("tony@bringardner.us"));
        assertEquals(Set.of(example), registry.findDomains());
    }

    @Test
    void domainsAreListedByKind() throws Exception {
        ParleyPrincipal example = BasicParleyPrincipal.domain(EntityId.random(), "example.com");
        registry.addPrincipal(example);
        BasicUserRegistry manager = registry;

        assertEquals(java.util.List.of("example.com"), names(manager.findPrincipals(null, UserRegistry.Kind.DOMAIN, 0)));
        assertEquals(java.util.List.of("tony@bringardner.us"), names(manager.findPrincipals(null, UserRegistry.Kind.USER, 0)));
        assertEquals(java.util.List.of("sales", "staff"), names(manager.findPrincipals(null, UserRegistry.Kind.GROUP, 0)));
        assertEquals(4, manager.findPrincipals(null, UserRegistry.Kind.ANY, 0).size(), "ANY includes the domain");
    }

    @Test
    void aDomainCannotLogInOrHoldAPassword() throws Exception {
        ParleyPrincipal example = BasicParleyPrincipal.domain(EntityId.random(), "example.com");
        registry.addPrincipal(example);

        assertThrows(IllegalArgumentException.class, () -> registry.setPassword(example.getId(), "secret".toCharArray()));
        assertEquals(AuthenticationResult.Status.REFUSED, login("example.com", "secret").getStatus());
        assertEquals(0, registry.findGroups(example).size());
    }

    @Test
    void aDomainIsNotChangedIntoAUserOrHeldAsAnAdministrator() throws Exception {
        BasicUserRegistry manager = registry;
        ParleyPrincipal example = BasicParleyPrincipal.domain(EntityId.random(), "example.com");
        manager.addPrincipal(example);

        assertThrows(IllegalArgumentException.class, () -> manager.setPassword(example, "secret".toCharArray()),
                "a domain has no password");
        assertFalse(manager.canModify(example), "a domain is not a principal that makes changes");

        ParleyPrincipal changed = manager.setAttribute(example, "owner", "tony");
        assertEquals(UserRegistry.Kind.DOMAIN, changed.getKind(), "a changed domain is still a domain");
        assertSame(changed, registry.findDomain("example.com"));
    }

    @Test
    void aChangeSetCreatesAndDeletesADomain() throws Exception {
        registry.apply(UserRegistry.SUPER_USER, new PrincipalChanges().createDomain("Example.com").setAttribute("example.com", "owner", "tony"));

        ParleyPrincipal domain = registry.findDomain("EXAMPLE.COM");
        assertNotNull(domain);
        assertEquals(UserRegistry.Kind.DOMAIN, domain.getKind());
        assertEquals("Example.com", domain.getName(), "the name as it was written");
        assertEquals(Set.of(domain), registry.findDomains());

        assertThrows(IllegalArgumentException.class, () -> registry.apply(UserRegistry.SUPER_USER, new PrincipalChanges().createDomain("example.com")),
                "the name is taken");
        assertThrows(IllegalArgumentException.class, () -> registry.apply(UserRegistry.SUPER_USER, new PrincipalChanges().createDomain("sales")),
                "the name of a group");
        assertEquals(1, registry.findDomains().size(), "a refused change set changes nothing");

        registry.apply(UserRegistry.SUPER_USER, new PrincipalChanges().delete("example.com"));
        assertNull(registry.findDomain("example.com"));
        assertEquals(0, registry.findDomains().size());
    }

    @Test
    void anAdministratorMayCreateADomainAndOtherUsersMayNot() throws Exception {
        registry.grant(tony.getId(), new BasicParleyPermission(StandardPermissions.ADMIN, null));
        ParleyPrincipal jose = registry.createUser("jose@bringardner.us");

        assertFalse(registry.apply(jose, new PrincipalChanges().createDomain("example.com")));
        assertEquals(0, registry.findDomains().size());
        assertTrue(registry.apply(tony, new PrincipalChanges().createDomain("example.com")));
        assertEquals(1, registry.findDomains().size());
    }

    @Test
    void usersAndGroupsKeepTheirKind() {
        assertEquals(UserRegistry.Kind.USER, tony.getKind());
        assertEquals(UserRegistry.Kind.GROUP, sales.getKind());
        ParleyPrincipal changed = registry.setAttribute(sales, "gid", "100");
        assertEquals(UserRegistry.Kind.GROUP, changed.getKind());
    }

    @Test
    void aPrincipalIsNeverOfKindAny() {
        assertThrows(IllegalArgumentException.class,
                () -> new BasicParleyPrincipal(EntityId.random(), "x", UserRegistry.Kind.ANY, null));
    }

    @Test
    void userChangesThatCantWorkAreRefused() throws Exception {
        final BasicUserRegistry manager = registry;
        final ParleyPrincipal stranger = BasicParleyPrincipal.user(EntityId.random(), "stranger");
        assertRefused(new Executable() {
            @Override
            public void execute() throws Throwable {
                manager.createUser("SALES");
            }
        }, "the name of a group");
        assertRefused(new Executable() {
            @Override
            public void execute() throws Throwable {
                manager.setPassword(sales, "pw".toCharArray());
            }
        }, "a group doesn't log in");
        assertRefused(new Executable() {
            @Override
            public void execute() throws Throwable {
                manager.setPassword(tony, new char[0]);
            }
        }, "an empty password");
        assertRefused(new Executable() {
            @Override
            public void execute() throws Throwable {
                manager.setEnabled(sales, false);
            }
        }, "a group isn't turned off");
        assertRefused(new Executable() {
            @Override
            public void execute() throws Throwable {
                manager.setAttribute(stranger, "maildrop", "x");
            }
        }, "a principal of another registry");
    }

    private static java.util.List<String> names(java.util.List<ParleyPrincipal> principals) {
        java.util.List<String> ret = new java.util.ArrayList<String>();
        for (ParleyPrincipal p : principals) {
            ret.add(p.getName());
        }
        return ret;
    }

    @Test
    void grantsAreManagedThroughTheRegistry() throws Exception {
        BasicUserRegistry manager = registry;
        final EntityId inbox = EntityId.random();
        final EntityId other = EntityId.random();
        ProtectedResource inboxResource = resource(inbox);
        ProtectedResource otherResource = resource(other);
        ParleyPermission write = new BasicParleyPermission(StandardPermissions.WRITE, null);
        ParleyPermission writeInbox = new BasicParleyPermission(StandardPermissions.WRITE, inbox);
        ParleyPermission read = new BasicParleyPermission(StandardPermissions.READ, null);
        Requester tonyIn = connected.loggedIn(AuthenticationResult.authenticated(tony, "password"));
        assertTrue(manager.supportsGrant(true, true));
        assertTrue(manager.supportsGrant(false, false));

        assertTrue(manager.grant(tony, writeInbox));
        assertFalse(manager.grant(tony, new BasicParleyPermission("WRITE", inbox)), "names ignore case: the same grant");
        assertEquals(AuthorizationResult.Status.ALLOWED, registry.checkPermission(tonyIn, write, inboxResource).getStatus(), "about that resource");
        assertEquals(AuthorizationResult.Status.ALLOWED, registry.checkPermission(tonyIn, writeInbox, null).getStatus(), "the needed permission names it");
        assertEquals(AuthorizationResult.Status.DENIED, registry.checkPermission(tonyIn, write, otherResource).getStatus(), "another resource");
        assertEquals(AuthorizationResult.Status.DENIED, registry.checkPermission(tonyIn, write, null).getStatus(), "the whole server");

        assertTrue(manager.grant(sales, read));
        registry.addMember(sales.getId(), tony.getId());
        assertEquals(AuthorizationResult.Status.ALLOWED, registry.checkPermission(tonyIn, read, otherResource).getStatus(),
                "a server-wide grant to a group holds on every resource");
        assertEquals(Set.of(writeInbox), manager.findGrants(tony), "its own grants, not its groups'");
        assertEquals(Set.of(read), manager.findGrants(sales));

        assertTrue(manager.revoke(tony, writeInbox));
        assertFalse(manager.revoke(tony, writeInbox));
        assertEquals(AuthorizationResult.Status.DENIED, registry.checkPermission(tonyIn, write, inboxResource).getStatus());
        assertEquals(0, manager.findGrants(tony).size());

        final ParleyPrincipal stranger = BasicParleyPrincipal.user(EntityId.random(), "stranger");
        assertRefused(new Executable() {
            @Override
            public void execute() throws Throwable {
                registry.grant(stranger, read);
            }
        }, "a principal of another registry");
    }

    private ProtectedResource resource(final EntityId id) {
        return new ProtectedResource() {
            @Override
            public EntityId getId() {
                return id;
            }

            @Override
            public String getType() {
                return "mailbox";
            }

            @Override
            public String getName() {
                return "INBOX";
            }

            @Override
            public EntityId getOwnerId() {
                return tony.getId();
            }
        };
    }

    @Test
    void aChangeSetIsMadeAllTogether() throws Exception {
        PrincipalChanges changes = new PrincipalChanges()
                .createUser("jose@bringardner.us")
                .setPassword("jose@bringardner.us", "pw".toCharArray())
                .setAttribute("jose@bringardner.us", "maildrop", "jose")
                .createGroup("support")
                .addMember("support", "jose@bringardner.us")
                .addMember("sales", "jose@bringardner.us")
                .grant("jose@bringardner.us", new BasicParleyPermission(StandardPermissions.READ, null));
        registry.apply(UserRegistry.SUPER_USER, changes);
        changes.clear();
        assertEquals(0, changes.getSteps().get(1).getPassword()[0], "clear wipes the password");
        ParleyPrincipal jose = registry.findPrincipal("jose@bringardner.us");
        assertEquals("jose", jose.getAttribute("maildrop"));
        assertEquals(AuthenticationResult.Status.AUTHENTICATED, login("jose@bringardner.us", "pw").getStatus());
        assertEquals(2, registry.findGroups(jose).size());
        assertEquals(1, registry.findGrants(jose).size());
    }

    @Test
    void aChangeSetThatFailsChangesNothing() throws Exception {
        final PrincipalChanges changes = new PrincipalChanges()
                .createUser("jose@bringardner.us")
                .setPassword("jose@bringardner.us", "pw".toCharArray())
                .createGroup("support")
                .addMember("support", "jose@bringardner.us")
                .setPassword("tony@bringardner.us", "new".toCharArray())
                .addMember("nosuchgroup", "jose@bringardner.us");
        IllegalArgumentException e = assertThrows(IllegalArgumentException.class, new Executable() {
            @Override
            public void execute() throws Throwable {
                registry.apply(UserRegistry.SUPER_USER, changes);
            }
        });
        assertTrue(e.getMessage().contains("nosuchgroup"), e.getMessage());
        assertNull(registry.findPrincipal("jose@bringardner.us"), "the user made by an earlier step is gone again");
        assertNull(registry.findPrincipal("support"));
        assertEquals(AuthenticationResult.Status.AUTHENTICATED, login("tony@bringardner.us", "secret").getStatus(), "the old password");
        assertEquals(3, registry.findPrincipals(null, UserRegistry.Kind.ANY, 0).size());
    }

    private static void assertRefused(Executable change, String why) {
        assertThrows(IllegalArgumentException.class, change, why);
    }

    // ---- who may change the registry ----

    private ParleyPrincipal admin() {
        ParleyPrincipal boss = BasicParleyPrincipal.user(EntityId.random(), "boss");
        registry.addPrincipal(boss);
        registry.grant(boss, new BasicParleyPermission(StandardPermissions.ADMIN, null));
        return boss;
    }

    private ParleyPrincipal groupAdmin() {
        ParleyPrincipal lead = BasicParleyPrincipal.user(EntityId.random(), "lead");
        registry.addPrincipal(lead);
        registry.grant(lead, new BasicParleyPermission(StandardPermissions.ADMIN, sales.getId()));
        return lead;
    }

    @Test
    void anAdministratorCanChangeAnything() throws Exception {
        ParleyPrincipal boss = admin();
        assertTrue(registry.canModify(boss));
        PrincipalChanges changes = new PrincipalChanges().createUser("ann").addMember("sales", "ann");
        assertTrue(registry.apply(boss, changes));
        assertNotNull(registry.findUser("ann"));
    }

    @Test
    void anAdministratorThroughAGroupCanChange() throws Exception {
        ParleyPrincipal member = BasicParleyPrincipal.user(EntityId.random(), "member");
        registry.addPrincipal(member);
        registry.addMember(staff, member);
        registry.grant(staff, new BasicParleyPermission(StandardPermissions.ADMIN, null));
        assertTrue(registry.canModify(member));
        assertTrue(registry.apply(member, new PrincipalChanges().createUser("bob")));
    }

    @Test
    void aGroupAdministratorChangesOnlyThatGroup() throws Exception {
        ParleyPrincipal lead = groupAdmin();
        assertTrue(registry.canModify(lead));
        assertTrue(registry.apply(lead, new PrincipalChanges().addMember("sales", "tony@bringardner.us")
                .setAttribute("sales", "note", "x")));
        assertTrue(registry.findGroups(tony).contains(sales));
        assertTrue(registry.apply(lead, new PrincipalChanges().removeMember("sales", "tony@bringardner.us")));
        assertFalse(registry.findGroups(tony).contains(sales));
        assertFalse(registry.apply(lead, new PrincipalChanges().addMember("staff", "tony@bringardner.us")), "another group");
        assertFalse(registry.apply(lead, new PrincipalChanges().createUser("eve")), "creating a user");
        assertFalse(registry.apply(lead, new PrincipalChanges().grant("sales",
                new BasicParleyPermission(StandardPermissions.READ, null))), "a grant");
        assertNull(registry.findUser("eve"));
    }

    @Test
    void aRefusedChangeSetChangesNothing() throws Exception {
        ParleyPrincipal lead = groupAdmin();
        PrincipalChanges changes = new PrincipalChanges().addMember("sales", "tony@bringardner.us")
                .createUser("eve");
        assertFalse(registry.apply(lead, changes));
        assertFalse(registry.findGroups(tony).contains(sales), "the first step was undone too");
    }

    @Test
    void thoseWithoutAuthorityAreRefused() throws Exception {
        assertFalse(registry.canModify(tony));
        assertFalse(registry.apply(tony, new PrincipalChanges().createUser("x")));
        assertFalse(registry.canModify(null));
        assertFalse(registry.apply(null, new PrincipalChanges().createUser("x")));
        assertFalse(registry.canModify(sales), "a group is never the one asking");
        ParleyPrincipal stranger = BasicParleyPrincipal.user(EntityId.random(), "stranger");
        assertFalse(registry.canModify(stranger), "not in this registry");
        ParleyPrincipal boss = admin();
        registry.setEnabled(boss, false);
        assertFalse(registry.canModify(boss), "switched off");
        assertFalse(registry.apply(boss, new PrincipalChanges().createUser("x")));
        assertNull(registry.findUser("x"));
    }

    @Test
    void aStepThatCannotWorkIsRolledBack() throws Exception {
        ParleyPrincipal boss = admin();
        PrincipalChanges changes = new PrincipalChanges().createUser("ann").addMember("nogroup", "ann");
        assertThrows(IllegalArgumentException.class, () -> registry.apply(boss, changes));
        assertNull(registry.findUser("ann"));
    }

    @Test
    void anEmptyChangeSetIsAllowedForAnAdministrator() throws Exception {
        assertTrue(registry.apply(admin(), new PrincipalChanges()));
    }

    @Test
    void aPasswordInAppliedChangesIsWiped() throws Exception {
        ParleyPrincipal boss = admin();
        PrincipalChanges changes = new PrincipalChanges().setPassword("tony@bringardner.us", "newpass".toCharArray());
        assertTrue(registry.apply(boss, changes));
        changes.clear();
        assertEquals(AuthenticationResult.Status.AUTHENTICATED, login("tony@bringardner.us", "newpass").getStatus());
    }

    @Test
    void theSuperUserMayMakeEveryChangeAndNobodyElseNeedsToBeThere() throws Exception {
        BasicUserRegistry fresh = new BasicUserRegistry(1);
        assertTrue(fresh.canModify(UserRegistry.SUPER_USER));
        assertFalse(fresh.canModify(null));
        assertTrue(fresh.apply(UserRegistry.SUPER_USER, new PrincipalChanges().createUser("root").grant("root", new BasicParleyPermission(StandardPermissions.ADMIN, null))));
        assertEquals("root", fresh.findPrincipal("root").getName());
        assertFalse(fresh.apply(null, new PrincipalChanges().createUser("nobody")), "null is nobody");
        assertNull(fresh.findPrincipal("nobody"));
    }

    @Test
    void theSuperUserIsNeverFoundAndItsNameIsReserved() throws Exception {
        BasicUserRegistry fresh = new BasicUserRegistry(1);
        assertNull(fresh.findPrincipal(UserRegistry.SUPER_USER.getName()));
        assertNull(fresh.findPrincipal(UserRegistry.SUPER_USER.getId()));
        assertThrows(IllegalArgumentException.class,
                () -> fresh.apply(UserRegistry.SUPER_USER, new PrincipalChanges().createUser(UserRegistry.SUPER_USER.getName())));
        assertThrows(IllegalArgumentException.class,
                () -> fresh.apply(UserRegistry.SUPER_USER, new PrincipalChanges().createGroup("PARLEY:Super-User")));
        assertTrue(UserRegistry.isSuperUser(UserRegistry.SUPER_USER));
        ParleyPrincipal lookalike = BasicParleyPrincipal.user(UserRegistry.SUPER_USER.getId(), UserRegistry.SUPER_USER.getName());
        assertFalse(UserRegistry.isSuperUser(lookalike), "the same id and name make no super user");
        assertFalse(fresh.canModify(lookalike));
        assertFalse(fresh.apply(lookalike, new PrincipalChanges().createUser("mallory")));
        assertThrows(IllegalArgumentException.class, () -> fresh.addPrincipal(lookalike));
        assertFalse(UserRegistry.isSuperUser(null));
    }

    @Test
    void anActiveUserChangesTheirOwnPasswordAndAttributesAndNothingElse() throws Exception {
        ParleyPrincipal pat = BasicParleyPrincipal.user(EntityId.random(), "pat@bringardner.us");
        registry.addPrincipal(pat);
        // tony holds no administrator permission: his own data is his
        assertFalse(registry.canModify(tony), "own data doesn't make an administrator");
        assertTrue(registry.apply(tony, new PrincipalChanges().setAttribute(tony.getName(), "forward", "a@example.org")
                .setAttribute(tony.getName(), "alias.sales", "true")));
        assertEquals("a@example.org", registry.findPrincipal(tony.getName()).getAttribute("forward"));
        assertTrue(registry.apply(tony, new PrincipalChanges().setPassword(tony.getName(), "newsecret".toCharArray())));
        assertEquals(AuthenticationResult.Status.AUTHENTICATED, login(tony.getName(), "newsecret").getStatus());
        assertEquals(AuthenticationResult.Status.REFUSED, login(tony.getName(), "secret").getStatus());
        // another user's data, a group, a user's standing and permissions are not
        assertFalse(registry.apply(tony, new PrincipalChanges().setAttribute(pat.getName(), "forward", "x@example.org")));
        assertFalse(registry.apply(tony, new PrincipalChanges().setAttribute("sales", "k", "v")));
        assertFalse(registry.apply(tony, new PrincipalChanges().setEnabled(tony.getName(), false)));
        assertFalse(registry.apply(tony, new PrincipalChanges().grant(tony.getName(), new BasicParleyPermission(StandardPermissions.ADMIN, null))));
        assertFalse(registry.apply(tony, new PrincipalChanges().addMember("sales", tony.getName())));
        assertFalse(registry.apply(tony, new PrincipalChanges().removePassword(tony.getName())));
        assertNull(registry.findPrincipal(pat.getName()).getAttribute("forward"));
        // all or none: a set with an own step and one that isn't changes nothing
        assertFalse(registry.apply(tony, new PrincipalChanges().setAttribute(tony.getName(), "forward", "b@example.org")
                .setAttribute(pat.getName(), "forward", "c@example.org")));
        assertEquals("a@example.org", registry.findPrincipal(tony.getName()).getAttribute("forward"));
        // a lookalike with another id, and a user who is turned off, are nobody
        ParleyPrincipal lookalike = BasicParleyPrincipal.user(EntityId.random(), tony.getName());
        assertFalse(registry.apply(lookalike, new PrincipalChanges().setAttribute(tony.getName(), "forward", "z@example.org")));
        assertTrue(registry.apply(UserRegistry.SUPER_USER, new PrincipalChanges().setEnabled(pat.getName(), false)));
        assertFalse(registry.apply(pat, new PrincipalChanges().setAttribute(pat.getName(), "forward", "p@example.org")));
    }
}
