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

import java.util.Map;
import java.util.Set;

import us.bringardner.parley.iam.UserRegistryUnavailableException;

/**
 * What a user and a group have in common: an id, a name inside one domain, a status, a free-form
 * attribute map and grants. Entities are read-only views; every change goes through the domain
 * (iam2 decision 12). A method that may have to ask the store throws
 * {@link UserRegistryUnavailableException} when the store can't be reached, which is not the
 * same as the entity not existing.
 */
public interface DomainEntity {

	/** @return the permanent id (a UUID as text), never reused (decision 24) */
	String getId();

	/** @return the name as it was written; names are compared without regard to case (decision 51) */
	String getName();

	/** @return the domain that owns this entity */
	Domain getDomain();

	/** @return this entity's own status (the domain's status is separate) */
	Status getStatus();

	/**
	 * @return the attributes (uid, gid, home, shell and so on), each name with one value; for a user
	 *         this includes {@link User#PRIMARY_GROUP_ATTRIBUTE}
	 * @throws UserRegistryUnavailableException when the store can't be reached
	 */
	Map<String, String> getAttributes() throws UserRegistryUnavailableException;

	/**
	 * @return the permission names granted to this entity itself, not through a group; the
	 *         names are bare words that each module owns (decisions 13 and 53)
	 * @throws UserRegistryUnavailableException when the store can't be reached
	 */
	Set<String> getPermissions() throws UserRegistryUnavailableException;
}
