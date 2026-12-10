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

import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;

/**
 * Changes to the users, groups, memberships, attributes and grants of one domain, made all
 * together or not at all ({@link Domain#apply}): adding a user with its password, attributes,
 * groups and grants, say (iam2 decision 61). It has the steps of today's PrincipalChanges, and
 * works the same way. The steps are made in the order they were added, and a step names its users
 * and groups by name within the domain, so it can name one an earlier step creates:
 * <pre>
 * DomainChanges changes = new DomainChanges()
 *         .createUser("tony")
 *         .setPassword("tony", password)
 *         .setAttribute("tony", "maildrop", "bringardner.us/tony")
 *         .createGroup("sales")
 *         .addMember("sales", "tony")
 *         .grant("tony", "shell");
 * domain.apply(changes);
 * changes.clear(); // wipes the password
 * </pre>
 * A step that finds nothing to change (adding a member already there, revoking a permission not
 * held, deleting a record that is already deleted) changes nothing and isn't an error. A change
 * set is not safe for use by several threads at once.
 */
public final class DomainChanges {

	/** What a step does. */
	public enum Action {
		CREATE_USER, CREATE_GROUP, DELETE, SET_ATTRIBUTE, ADD_MEMBER, REMOVE_MEMBER,
		SET_PASSWORD, REMOVE_PASSWORD, SET_ENABLED, GRANT, REVOKE
	}

	/** One step: an action and what it needs. Read by a domain carrying out {@link Domain#apply}. */
	public static final class Step {
		private final Action action;
		private final String name;
		private final String other;
		private final String value;
		private final char[] password;
		private final boolean enabled;

		private Step(Action action, String name, String other, String value, char[] password, boolean enabled) {
			this.action = action;
			this.name = name;
			this.other = other;
			this.value = value;
			this.password = password;
			this.enabled = enabled;
		}

		/** @return what the step does */
		public Action getAction() {
			return action;
		}

		/**
		 * @return the user or group the step is about: the one created, deleted or changed, the
		 *         group for {@link Action#ADD_MEMBER} and {@link Action#REMOVE_MEMBER}, the holder
		 *         for a grant
		 */
		public String getName() {
			return name;
		}

		/** @return the member user, for {@link Action#ADD_MEMBER} and {@link Action#REMOVE_MEMBER}; else null */
		public String getMember() {
			return action == Action.ADD_MEMBER || action == Action.REMOVE_MEMBER ? other : null;
		}

		/** @return the attribute's name, for {@link Action#SET_ATTRIBUTE}; else null */
		public String getAttribute() {
			return action == Action.SET_ATTRIBUTE ? other : null;
		}

		/** @return the attribute's value (null removes it), for {@link Action#SET_ATTRIBUTE} */
		public String getValue() {
			return value;
		}

		/** @return the permission name, for {@link Action#GRANT} and {@link Action#REVOKE}; else null */
		public String getPermission() {
			return action == Action.GRANT || action == Action.REVOKE ? other : null;
		}

		/**
		 * @return the new password, for {@link Action#SET_PASSWORD}: the change set's own copy
		 *         itself, not another copy, so that {@link DomainChanges#clear} wipes the only one
		 */
		public char[] getPassword() {
			return password;
		}

		/** @return true to turn the user on, for {@link Action#SET_ENABLED} */
		public boolean isEnabled() {
			return enabled;
		}

		@Override
		public String toString() {
			switch (action) {
			case ADD_MEMBER:
			case REMOVE_MEMBER:
				return action + " " + other + " in " + name;
			case SET_ATTRIBUTE:
				return action + " " + name + " " + other + "=" + value;
			case SET_ENABLED:
				return action + " " + name + " " + enabled;
			case GRANT:
			case REVOKE:
				return action + " " + other + " to " + name;
			default:
				return action + " " + name;
			}
		}
	}

	private final List<Step> steps = new ArrayList<Step>();

	private DomainChanges add(Action action, String name, String other, String value, char[] password,
			boolean enabled) {
		steps.add(new Step(action, required("the name of a user or group", name), other, value, password, enabled));
		return this;
	}

	private static String required(String what, String text) {
		if (text == null || text.isEmpty()) {
			throw new IllegalArgumentException("A step needs " + what);
		}
		return text;
	}

	/** Make a user with no password, groups or attributes, active. */
	public DomainChanges createUser(String name) {
		return add(Action.CREATE_USER, name, null, null, null, true);
	}

	/** Make a group with no members or attributes, active. */
	public DomainChanges createGroup(String name) {
		return add(Action.CREATE_GROUP, name, null, null, null, true);
	}

	/**
	 * Delete a user or group: its status becomes deleted and nothing else is touched, so the
	 * name can be used again and the record can be brought back (decisions 28, 29 and 62).
	 */
	public DomainChanges delete(String name) {
		return add(Action.DELETE, name, null, null, null, true);
	}

	/** Set an attribute of a user or group; a null value removes it. */
	public DomainChanges setAttribute(String name, String attribute, String value) {
		return add(Action.SET_ATTRIBUTE, name, required("an attribute name", attribute), value, null, true);
	}

	/** Put a user in a group. */
	public DomainChanges addMember(String group, String member) {
		return add(Action.ADD_MEMBER, group, required("a member", member), null, null, true);
	}

	/** Take a user out of a group. */
	public DomainChanges removeMember(String group, String member) {
		return add(Action.REMOVE_MEMBER, group, required("a member", member), null, null, true);
	}

	/**
	 * Give a user a password, replacing any it had. The change set keeps its own copy of the
	 * array, until {@link #clear}.
	 */
	public DomainChanges setPassword(String user, char[] password) {
		if (password == null || password.length == 0) {
			throw new IllegalArgumentException("A password can't be empty");
		}
		return add(Action.SET_PASSWORD, user, null, null, Arrays.copyOf(password, password.length), true);
	}

	/** Take a user's password away. */
	public DomainChanges removePassword(String user) {
		return add(Action.REMOVE_PASSWORD, user, null, null, null, true);
	}

	/** Make a user active (true) or inactive (false); a user in any other status is made active or inactive. */
	public DomainChanges setEnabled(String user, boolean enabled) {
		return add(Action.SET_ENABLED, user, null, null, null, enabled);
	}

	/** Give a user or group a permission, by its bare name (decision 53). */
	public DomainChanges grant(String holder, String permission) {
		return add(Action.GRANT, holder, required("a permission name", permission), null, null, true);
	}

	/** Take a permission away from a user or group. */
	public DomainChanges revoke(String holder, String permission) {
		return add(Action.REVOKE, holder, required("a permission name", permission), null, null, true);
	}

	/** @return the steps, in order; read-only */
	public List<Step> getSteps() {
		return Collections.unmodifiableList(steps);
	}

	/** @return true when there are no steps */
	public boolean isEmpty() {
		return steps.isEmpty();
	}

	/** Wipe the passwords this change set holds; call it when the changes have been applied. */
	public void clear() {
		for (Step step : steps) {
			if (step.password != null) {
				Arrays.fill(step.password, '\0');
			}
		}
	}

	@Override
	public String toString() {
		return steps.toString();
	}
}
