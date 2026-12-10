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
package us.bringardner.parley.iam.domain;

import java.util.List;
import java.util.Optional;
import java.util.Set;

import us.bringardner.parley.iam.Credential;
import us.bringardner.parley.iam.StoredCredentialType;
import us.bringardner.parley.iam.UserRegistryUnavailableException;

/**
 * A namespace and trust boundary that owns its users and groups and authenticates them
 * (iam2 decisions 1, 2, 8 and 14). Lookups find only what is active: a user or group whose
 * status is not active, or that belongs to a domain that is not, is not found (decision 34).
 * Names are compared without regard to case.
 */
public interface Domain {

	/** @return the permanent id (a UUID as text) */
	String getId();

	/** @return the domain name as it was written, for example example.com */
	String getName();

	/** @return this domain's status */
	Status getStatus();

	/**
	 * @return the names of the authentication mechanisms this domain allows (decision 15), in
	 *         lower case; data for a protocol to advertise and for an administrator to see
	 */
	Set<String> getAuthenticationMechanisms();

	/**
	 * @param name the user name without the domain
	 * @return the active user, or empty
	 * @throws UserRegistryUnavailableException when the store can't be reached
	 */
	Optional<User> findUser(String name) throws UserRegistryUnavailableException;

	/**
	 * @param name the group name without the domain
	 * @return the active group, or empty
	 * @throws UserRegistryUnavailableException when the store can't be reached
	 */
	Optional<Group> findGroup(String name) throws UserRegistryUnavailableException;

	/**
	 * @return every active user in the domain
	 * @throws UserRegistryUnavailableException when the store can't be reached
	 */
	List<User> getUsers() throws UserRegistryUnavailableException;

	/**
	 * @return every active group in the domain
	 * @throws UserRegistryUnavailableException when the store can't be reached
	 */
	List<Group> getGroups() throws UserRegistryUnavailableException;

	/**
	 * @param name an attribute name such as uid or gid
	 * @param value the value to match exactly
	 * @return the active users and groups that have the attribute with that value (NFS finds
	 *         a user by uid and a group by gid this way); every domain answers for every name
	 * @throws UserRegistryUnavailableException when the store can't be reached
	 */
	List<DomainEntity> findByAttribute(String name, String value) throws UserRegistryUnavailableException;

	/**
	 * @param kind the kind of credential the protocol will offer
	 * @param stored for a proof, the kind of stored secret it needs; otherwise null
	 * @return true when this domain can check that kind of credential, so a protocol knows what
	 *         to advertise (as today's UserRegistry.supports does)
	 */
	boolean supports(Class<? extends Credential> kind, StoredCredentialType stored);

	/**
	 * Checks a credential the protocol built, in the protocol's own flow: for a proof the domain
	 * finds the user's stored secret and hands it to the credential's check; for a password it
	 * checks the stored hash; for a token or certificate it finds the user the credential names.
	 * Only an active user in an active domain can log in. Stored secrets are passed to the check
	 * and are never returned to the caller (decision 19).
	 *
	 * @param credential what the client offered
	 * @return how the login ended; never null and never an exception
	 */
	LoginResult authenticate(Credential credential);

	/**
	 * Makes the changes all together or not at all, in one transaction (decisions 12 and 61).
	 * The steps are made in order and each sees what the earlier ones did, so a step can name a
	 * user or group an earlier step created. A step that finds nothing to change is not an
	 * error. Nothing is stored when any step fails. The domain does not check who is asking;
	 * the application decides that.
	 * <p>
	 * Setting a password stores one scram-sha-256 credential, which also checks a plain
	 * password (decision 63). Deleting sets the status to deleted and nothing else (decision 62).
	 * Making a user active again, or creating a user with a name that is not in use, works as
	 * the status rules say (decisions 29 and 41).
	 *
	 * @param changes what to do; the caller clears it afterwards
	 * @throws IllegalArgumentException when a step can't work (a name that isn't there, a name
	 *             already in use, a group named as a user); nothing was changed
	 * @throws UserRegistryUnavailableException when the store can't be reached; nothing was
	 *             changed
	 */
	void apply(DomainChanges changes) throws UserRegistryUnavailableException;
}
