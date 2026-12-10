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

import java.util.Optional;
import java.util.Set;

import us.bringardner.parley.iam.UserRegistryUnavailableException;

/**
 * A name within one domain, such as alice in example.com. A user knows which groups it belongs
 * to (decision 10) and is the identity a session holds once it is authenticated (decision 17).
 */
public interface User extends DomainEntity {

	/** The attribute that holds the entity id of the user's primary group (decision 48). */
	String PRIMARY_GROUP_ATTRIBUTE = "primary_group";

	/**
	 * @return the groups this user belongs to, all in this user's domain
	 * @throws UserRegistryUnavailableException when the store can't be reached
	 */
	Set<Group> getGroups() throws UserRegistryUnavailableException;

	/**
	 * @return the group used for file ownership, or empty when the user has none; it is one of
	 *         {@link #getGroups()}
	 * @throws UserRegistryUnavailableException when the store can't be reached
	 */
	Optional<Group> getPrimaryGroup() throws UserRegistryUnavailableException;

	/**
	 * @param permission a permission name; names are compared without regard to case, as the mail
	 *            admin and the servers already do
	 * @return true when the user, or any group the user belongs to, has been granted it
	 * @throws UserRegistryUnavailableException when the store can't be reached
	 */
	default boolean isPermitted(String permission) throws UserRegistryUnavailableException {
		if (contains(getPermissions(), permission)) {
			return true;
		}
		for (Group g : getGroups()) {
			if (contains(g.getPermissions(), permission)) {
				return true;
			}
		}
		return false;
	}

	/** @return true when the set holds the name, ignoring case */
	static boolean contains(Set<String> names, String permission) {
		for (String n : names) {
			if (n.equalsIgnoreCase(permission)) {
				return true;
			}
		}
		return false;
	}
}
