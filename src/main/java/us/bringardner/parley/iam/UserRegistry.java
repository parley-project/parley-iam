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
package us.bringardner.parley.iam;

import java.io.Closeable;
import java.io.IOException;
import java.util.Collections;
import java.util.List;
import java.util.Set;

import us.bringardner.parley.iam.principal.BasicParleyPrincipal;

/**
 * The one place the framework asks about users: who they are, what secrets they have,
 * what groups they are in and what permissions they hold. It is implemented by the
 * application (a file, a database, LDAP, single sign-on), and everything it returns is
 * read-only to the framework.
 * <p>
 * The same interface is how an application changes the registry, for a principal that has the
 * authority: {@link #canModify} asks whether a principal can change things at all, and
 * {@link #apply} makes a set of changes on its behalf. What gives a principal that authority is
 * each registry's own business: the interface fixes no permission names. A registry that can't
 * be changed (the default) answers false to both.
 * <p>
 * The reads in the first part of the interface see only users and groups that can log in and
 * hold permissions; the reads for a management page ({@link #findDirectGroups}, {@link #isEnabled},
 * {@link #findPrincipals}, {@link #findGrants}) also see users that are turned off, so an
 * administrator can turn one on again. They have defaults for a registry that has nothing to
 * manage.
 */
public interface UserRegistry extends Closeable {

    /**
     * The application itself, as the principal that makes changes to a registry. A registry lets it
     * make every change ({@link #canModify} and {@link #apply} accept it) and never returns it from a
     * lookup or a login: it has no credential, and its name and id are reserved, so no user, group or
     * domain can take them. Its id is random, new each time the process starts, so it is never stored
     * or sent anywhere that could be read back. It is recognised by this very object
     * ({@link #isSuperUser}), never by its name or id, so no data can make a principal that counts as
     * the super user: it is trusted only inside the process that holds the registry.
     *
     * @since 2.0.0
     */
    ParleyPrincipal SUPER_USER = BasicParleyPrincipal.user(EntityId.of(java.util.UUID.randomUUID().toString()), "parley:super-user");

    /**
     * Is this principal the {@link #SUPER_USER}? It is only when it is that very object; a principal with the
     * same name or id, however it was made, is not.
     *
     * @param principal who, or null
     * @return true for the super user
     * @since 2.0.0
     */
    static boolean isSuperUser(ParleyPrincipal principal) {
        return principal != null && principal == SUPER_USER;
    }

    /**
     * Setting naming the registry class a server or application uses when it was given none: a
     * public class with a no-argument constructor. A server also has its own
     * {@code <prefix>.authenticationProvider} for this, which wins.
     *
     * @since 2.0.0
     */
    String PROPERTY_REGISTRY = "parley.iam.registry";

    /**
     * The property prefix of a registry's own settings when its user gives none
     * ({@link #initialize()}): the settings are {@code parley.iam.registry.<name>}.
     *
     * @since 2.0.0
     */
    String DEFAULT_PROPERTY_PREFIX = PROPERTY_REGISTRY;

    /**
     * Can every user who can log in use this kind of credential? A server offers a login
     * method only when the answer is yes, because a client that picks an offered method
     * often can't fall back to another.
     *
     * @param kind the credential class, for example {@code PasswordCredential.class}
     * @param stored for a proof, the kind of stored secret it needs; otherwise null
     */
    boolean supports(Class<? extends Credential> kind, StoredCredentialType stored);

    /**
     * Check a credential this registry checks itself: a password, a token, a certificate,
     * vouched. Proofs don't come here; the framework runs their verifier (see
     * {@link #findStoredCredential}). For an unknown user, take as long as for a known one.
     */
    AuthenticationResult authenticate(Credential credential);

    /**
     * For a proof: the user's stored secret of that kind, or null when the user has none.
     * Must be quick: no waiting on a client.
     */
    StoredCredential findStoredCredential(String user, StoredCredentialType type)
            throws UserRegistryUnavailableException;

    /** Told how a proof ended, for a registry that records logins. The default does nothing. */
    default void recordOutcome(String user, AuthenticationResult result) {
    }

    /**
     * Look a principal up by any name it goes by (an alias, another case).
     *
     * @return the principal, carrying its canonical name, or null when there is none
     */
    ParleyPrincipal findPrincipal(String name) throws UserRegistryUnavailableException;

    /**
     * Look a user up by any name it goes by: {@link #findPrincipal(String)} with groups and
     * domains left out. Ask this wherever the name must be a user's, such as a login, a mail
     * recipient or the owner of a mail store, so a group's or a domain's name is never taken for
     * a user's. The default asks {@code findPrincipal} and drops anything that is not a user; a
     * registry may answer it more directly.
     *
     * @return the user, carrying its canonical name, or null when there is none or the name is a
     *         group's or a domain's
     * @throws UserRegistryUnavailableException when the registry can't answer now
     * @since 2.0.0
     */
    default ParleyPrincipal findUser(String name) throws UserRegistryUnavailableException {
        ParleyPrincipal principal = findPrincipal(name);
        if (principal == null || principal.getKind() != Kind.USER) {
            return null;
        }
        return principal;
    }

    /**
     * Look a domain up by any name it goes by: {@link #findPrincipal(String)} with users and
     * groups left out.
     *
     * @return the domain, carrying its canonical name, or null when there is none or the name is
     *         a user's or a group's
     * @throws UserRegistryUnavailableException when the registry can't answer now
     * @since 2.0.0
     */
    default ParleyPrincipal findDomain(String name) throws UserRegistryUnavailableException {
        ParleyPrincipal principal = findPrincipal(name);
        if (principal == null || principal.getKind()!=Kind.DOMAIN) {
            return null;
        }
        return principal;
    }

    /** @return the principal with this id, or null when there is none */
    ParleyPrincipal findPrincipal(EntityId id) throws UserRegistryUnavailableException;

    /**
     * The groups this principal is in, directly or through other groups (Tony in sales, sales
     * in staff: both). The registry is the authority for membership: a principal doesn't know
     * its groups, so code that needs them asks here, and may keep the answer for a session.
     * The default is for a registry that has no groups.
     *
     * @param principal a user or a group of this registry
     * @return the groups; empty when it is in none or isn't in this registry; never null
     * @throws UserRegistryUnavailableException when the registry can't answer now
     */
    default Set<ParleyPrincipal> findGroups(ParleyPrincipal principal) throws UserRegistryUnavailableException {
        return Collections.emptySet();
    }

    /**
     * Read what the registry keeps again now, if it changed, without waiting for the registry's own
     * interval. For an application that just learned of, or made, a change and is about to read it.
     * The default is for a registry that is always current: it does nothing and returns false.
     *
     * @return true if anything was read again
     * @throws UserRegistryUnavailableException when the registry can't answer now
     * @since 2.0.0
     */
    default boolean refresh() throws UserRegistryUnavailableException {
        return false;
    }

    /**
     * Every domain of this registry. The default is for a registry that has no domains.
     *
     * @return the domains; empty when there are none; never null
     * @throws UserRegistryUnavailableException when the registry can't answer now
     * @since 2.0.0
     */
    default Set<ParleyPrincipal> findDomains() throws UserRegistryUnavailableException {
        return Collections.emptySet();
    }

    /**
     * The group's direct members: the users and groups put in it, not the members of those
     * groups. The default is for a registry that has no groups.
     *
     * @param group a group of this registry
     * @return the members; empty when it has none or isn't a group of this registry; never null
     * @throws UserRegistryUnavailableException when the registry can't answer now
     */
    default Set<ParleyPrincipal> findMembers(ParleyPrincipal group) throws UserRegistryUnavailableException {
        return Collections.emptySet();
    }

    /**
     * The principals, users and groups, that have an attribute with this value: the users with
     * {@code uid} 1000, the groups with {@code gid} 100. The values are compared as
     * {@link ParleyPrincipal#hasAttribute} compares them. A turned-off user isn't found, as
     * for {@link #findPrincipal(String)}. Every registry answers for every attribute (one with
     * no index scans what it holds): an empty set means nobody has it. It is the registry's business whether the attribute is unique: the caller takes the
     * principal it needs from the set.
     *
     * @param name the attribute's name
     * @param value the value looked for
     * @return the principals; empty when there are none; never null
     * @throws UserRegistryUnavailableException when the registry can't answer now
     * @since 2.0.0
     */
    Set<ParleyPrincipal> findByAttribute(String name, Object value) throws UserRegistryUnavailableException;

    /**
     * May this requester have this permission on this resource (or on the server as a whole
     * when the resource is null)? The registry decides everything behind the answer: which
     * permissions the principal holds, through groups or otherwise, what they cover, and what
     * a requester with nobody logged in gets. A permission held on the server as a whole holds
     * on every resource of that server, so a registry that keeps such a grant answers a check
     * about a resource from it. The framework never compares permissions (rule
     * 5); it only acts on the answer. The requester carries the facts the framework supplies
     * (rule 3), so a registry can apply conditions of its own.
     *
     * @param requester who is asking; {@link Requester#getPrincipal()} is null when nobody is
     *            logged in
     * @param needed the permission the command or the application needs
     * @param resource what it is about, or null for the server as a whole
     * @return ALLOWED, DENIED, or UNAVAILABLE when the registry can't answer now; never null
     */
    AuthorizationResult checkPermission(Requester requester, ParleyPermission needed,
            ProtectedResource resource);

    // ---- For managing: reads that also see users that are turned off -------------------

    /** What a principal is, and which principals {@link #findPrincipals} lists. */
    enum Kind {
        /** Users only */
        USER,
        /** Groups only */
        GROUP,
        /** Domains only */
        DOMAIN,
        /** Users, groups and domains; a filter only, never the kind of a principal */
        ANY
    }

    /**
     * The groups this user or group was put in directly, not the groups those are in, for a
     * management page. A turned-off user's groups are listed too, though {@link #findGroups}
     * gives none while it is off, so its groups can be seen and changed without turning it on.
     * The default is for a registry whose groups don't nest: it asks {@link #findGroups}.
     *
     * @param principal a user or group of this registry
     * @return its groups; empty when it is in none; never null
     * @throws IllegalArgumentException when the principal isn't in this registry
     * @throws UserRegistryUnavailableException when the store can't be read now
     * @since 2.0.0
     */
    default Set<ParleyPrincipal> findDirectGroups(ParleyPrincipal principal) throws UserRegistryUnavailableException {
        return findGroups(principal);
    }

    /**
     * A user who is turned off can't log in, holds no permissions and isn't found by
     * {@link #findPrincipal(String)}, as if it were gone. The default is for a registry that
     * can't turn a user off: a principal it finds is on.
     *
     * @param user a user of this registry
     * @return false when the user is turned off; true for a group or a domain, which have no on and off
     * @throws UserRegistryUnavailableException when the store can't be read now
     * @since 2.0.0
     */
    default boolean isEnabled(ParleyPrincipal user) throws UserRegistryUnavailableException {
        return user != null && (user.getKind() != Kind.USER || findPrincipal(user.getId()) != null);
    }

    /**
     * List principals whose names start with a prefix, for a management page: sorted by name,
     * turned-off users included. Names are compared as the registry compares them. The default
     * is for a registry that can't list what it holds: it lists nothing.
     *
     * @param prefix the start of the names; null or empty lists every principal
     * @param kind users, groups, or both
     * @param limit the most to list; 0 or less for no limit
     * @return the principals; never null
     * @throws UserRegistryUnavailableException when the store can't be read now
     * @since 2.0.0
     */
    default List<ParleyPrincipal> findPrincipals(String prefix, Kind kind, int limit)
            throws UserRegistryUnavailableException {
        return Collections.emptyList();
    }

    /**
     * Does this registry keep this kind of grant? An application asks before it offers a grant,
     * as a server asks {@link #supports} before it offers a login method. The default keeps none.
     *
     * @param toGroup true for a grant to a group, false for one to a user
     * @param onResource true for a grant about one resource, false for one about the server as a whole
     * @return true when a grant step of {@link #apply} keeps such grants
     * @since 2.0.0
     */
    default boolean supportsGrant(boolean toGroup, boolean onResource) {
        return false;
    }

    /**
     * The permissions granted to this user or group itself, not through its groups, for a
     * management page. A turned-off user's grants are listed too. The default is for a registry
     * that keeps no grants.
     *
     * @param holder a user or group of this registry
     * @return its grants; empty when it has none; never null
     * @throws IllegalArgumentException when the holder isn't in this registry
     * @throws UserRegistryUnavailableException when the store can't be read now
     * @since 2.0.0
     */
    default Set<ParleyPermission> findGrants(ParleyPrincipal holder) throws UserRegistryUnavailableException {
        return Collections.emptySet();
    }

    // ---- Changing the registry, for a principal that has the authority -----------------

    /**
     * Can this principal change the registry at all? It doesn't know which change is wanted, so
     * it is true for anyone who may change something, a group's administrator as well as a super
     * user; {@link #apply} can still refuse a step outside that principal's scope. A user
     * interface asks this to decide whether to offer editing. What gives the authority is the
     * registry's own business. The default is for a registry that can't be changed: false.
     *
     * @param principal who would make the change; null means nobody
     * @return true when the principal may change something
     * @throws UserRegistryUnavailableException when the registry can't answer now
     * @since 2.0.0
     */
    default boolean canModify(ParleyPrincipal principal) throws UserRegistryUnavailableException {
        return false;
    }

    /**
     * Make every change in the set on behalf of this principal, in order, or none of them:
     * either all the steps are made and stored together, or the registry and its store are as
     * they were. Use it for anything that must happen together (adding a user with its password,
     * attributes, groups and grants). It is the only way to change a registry through this
     * interface.
     * <p>
     * The registry checks the principal's authority for every step, and refuses the whole set
     * when it lacks it for any: the answer is false, and nothing is changed. A user owns their
     * own data: an active user may set their own password and their own attributes
     * ({@link PrincipalChanges.Step#isOwnData}) without being an administrator, so a registry that
     * keeps users lets them through for those steps and for no other (their name, permissions, groups and whether they are
     * turned on stay with an administrator). {@link #canModify} stays about administrators and
     * is not true for that reason alone. False means only
     * that. A step that can't work (a name already taken, a principal that isn't there, a grant
     * the registry doesn't keep) is a fault, not a refusal, and so is a store that can't be
     * reached. The default is for a registry that can't be changed: false.
     *
     * @param principal who makes the change; null means nobody, so nothing is changed
     * @param changes the steps
     * @return true when every step was made; false when the principal isn't allowed
     * @throws IllegalArgumentException when a step can't work; nothing was changed
     * @throws UserRegistryUnavailableException when the store can't be read or changed now;
     *             nothing was changed
     * @since 2.0.0
     */
    default boolean apply(ParleyPrincipal principal, PrincipalChanges changes)
            throws UserRegistryUnavailableException {
        return false;
    }

    /**
     * Start this registry, reading its own settings under {@link #DEFAULT_PROPERTY_PREFIX}: the
     * same as {@code initialize(DEFAULT_PROPERTY_PREFIX)}. An application that has no server
     * prefix of its own calls this.
     *
     * @throws IOException if the settings are missing or wrong, or the store can't be used
     *         (a {@link UserRegistryUnavailableException})
     * @since 2.0.0
     */
    default void initialize() throws IOException {
        initialize(DEFAULT_PROPERTY_PREFIX);
    }

    /**
     * Start this registry. The framework calls this once, right after it makes the class a
     * setting names, and the registry reads its own settings, whatever it keeps them in; nothing
     * about how it stores users is part of this interface. A registry that needs no setup
     * ignores it (the default does nothing).
     * <p>
     * The argument says where to find the settings, to start with the property prefix of the server
     * or application that uses the registry: a registry that has a setting of its own looks for
     * {@code <propertyPrefix>.<name>} first, then for the shared {@code parley.iam.registry.<name>}.
     *
     * @param propertyPrefix the property prefix of the user of this registry, or
     *        {@link #DEFAULT_PROPERTY_PREFIX}
     * @throws IOException if the settings are missing or wrong, or the store can't be used
     *         (a {@link UserRegistryUnavailableException})
     * @since 2.0.0
     */
    default void initialize(String propertyPrefix) throws IOException {
    }

    /** Let go of connections and caches. The default does nothing. */
    @Override
    default void close() throws IOException {
    }
}
