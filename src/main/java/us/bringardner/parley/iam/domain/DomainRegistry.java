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

import us.bringardner.parley.iam.UserRegistryUnavailableException;

/**
 * The store of domains: the one thing an application opens. A file, a database or any other
 * store can implement it. Listing the active domains is the startup check that shows the
 * registry works (iam2 decisions 36 and 37).
 */
public interface DomainRegistry {

	/**
	 * @return the active domains
	 * @throws UserRegistryUnavailableException when the store can't be reached
	 */
	List<Domain> getDomains() throws UserRegistryUnavailableException;

	/**
	 * @param name the domain name, compared without regard to case
	 * @return the active domain, or empty
	 * @throws UserRegistryUnavailableException when the store can't be reached
	 */
	Optional<Domain> findDomain(String name) throws UserRegistryUnavailableException;
}
