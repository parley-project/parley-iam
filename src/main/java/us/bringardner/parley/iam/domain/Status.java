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

import java.util.Locale;
import java.util.Objects;

/**
 * The state of a domain, user or group. A status is a row in the registry's status table
 * (an id, a name and a description), so the set of statuses is data, not a list in code.
 * The framework relies on one fact: only the status named {@value #ACTIVE} allows login and
 * lookups. Every other status is a label whose meaning the application decides.
 * (iam2 decisions 28, 31, 32 and 33)
 */
public final class Status {

	/** The one status that allows login and lookups. */
	public static final String ACTIVE = "active";

	private final int id;
	private final String name;
	private final String description;

	/**
	 * @param id the status table's id
	 * @param name the status name, for example "active", "inactive", "deleted", "locked" or "pending"
	 * @param description what the status means, or null
	 */
	public Status(int id, String name, String description) {
		this.id = id;
		this.name = Objects.requireNonNull(name, "name").toLowerCase(Locale.ROOT);
		this.description = description;
	}

	/** @return the status table's id */
	public int getId() {
		return id;
	}

	/** @return the status name, in lower case */
	public String getName() {
		return name;
	}

	/** @return what the status means, or null */
	public String getDescription() {
		return description;
	}

	/** @return true only for the status named {@value #ACTIVE} */
	public boolean isActive() {
		return ACTIVE.equals(name);
	}

	@Override
	public boolean equals(Object other) {
		return other instanceof Status && ((Status) other).id == id;
	}

	@Override
	public int hashCode() {
		return id;
	}

	@Override
	public String toString() {
		return name;
	}
}
