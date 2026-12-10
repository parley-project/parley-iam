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

import us.bringardner.parley.iam.StoredCredential;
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

	/** @return the names of the authentication mechanisms this domain allows (decision 15), in lower case */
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
	 * @param type the kind of stored credential
	 * @param lookupKey the indexed key: a public key or certificate fingerprint, or a token hash
	 * @return the active user that holds it, or empty; for a login where the client names no user
	 * @throws UserRegistryUnavailableException when the store can't be reached
	 */
	Optional<User> findUserByCredential(StoredCredentialType type, String lookupKey)
			throws UserRegistryUnavailableException;

	/**
	 * What an {@link AuthenticationMechanism} reads to check a proof. The values are what the
	 * registry stores and never a recoverable password (decision 19).
	 *
	 * @param user the user
	 * @param type the kind of stored credential
	 * @return the user's credentials of that kind; empty when there are none
	 * @throws UserRegistryUnavailableException when the store can't be reached
	 */
	List<StoredCredential> getCredentials(User user, StoredCredentialType type)
			throws UserRegistryUnavailableException;

	/**
	 * @param mechanism the name the client chose; compared without regard to case
	 * @return a new exchange, or empty when this domain does not allow the mechanism
	 */
	Optional<AuthenticationExchange> startAuthentication(String mechanism);
}
