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

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;

import us.bringardner.parley.iam.StoredCredential;
import us.bringardner.parley.iam.StoredCredentialType;
import us.bringardner.parley.iam.UserRegistryUnavailableException;

/**
 * A small in-memory registry that exists to try the iam2 interfaces: one active domain list,
 * case-insensitive names, an "inactive" status that hides records, a store that can be switched
 * off, and two test mechanisms. It is not a product.
 */
class MemoryDomainRegistry implements DomainRegistry {

	static final Status ACTIVE = new Status(1, "active", "can log in");
	static final Status INACTIVE = new Status(2, "inactive", "cannot log in");
	/** A stored secret kind that only these tests use; the value is a String. */
	static final StoredCredentialType TEST_SECRET = new StoredCredentialType("test-secret");

	private final Map<String, MemDomain> domains = new LinkedHashMap<>();
	volatile boolean down;

	MemDomain addDomain(String name, Status status) {
		MemDomain d = new MemDomain(this, name, status);
		domains.put(name.toLowerCase(Locale.ROOT), d);
		return d;
	}

	void check() throws UserRegistryUnavailableException {
		if (down) {
			throw new UserRegistryUnavailableException("the store is switched off");
		}
	}

	@Override
	public List<Domain> getDomains() throws UserRegistryUnavailableException {
		check();
		List<Domain> ret = new ArrayList<>();
		for (MemDomain d : domains.values()) {
			if (d.getStatus().isActive()) {
				ret.add(d);
			}
		}
		return ret;
	}

	@Override
	public Optional<Domain> findDomain(String name) throws UserRegistryUnavailableException {
		check();
		MemDomain d = domains.get(name.toLowerCase(Locale.ROOT));
		return d != null && d.getStatus().isActive() ? Optional.of(d) : Optional.empty();
	}

	static class MemDomain implements Domain {
		final MemoryDomainRegistry registry;
		final String name;
		final Status status;
		final Map<String, MemEntity> entities = new LinkedHashMap<>();
		final Map<String, List<StoredCredential>> credentials = new LinkedHashMap<>();
		final Map<String, AuthenticationMechanism> mechanisms = new TreeMap<>();
		private int nextId = 1;

		MemDomain(MemoryDomainRegistry registry, String name, Status status) {
			this.registry = registry;
			this.name = name;
			this.status = status;
		}

		MemUser addUser(String userName, Status userStatus) {
			MemUser u = new MemUser(this, "u" + nextId++, userName, userStatus);
			entities.put(userName.toLowerCase(Locale.ROOT) + "|user", u);
			return u;
		}

		MemGroup addGroup(String groupName) {
			MemGroup g = new MemGroup(this, "g" + nextId++, groupName, ACTIVE);
			entities.put(groupName.toLowerCase(Locale.ROOT) + "|group", g);
			return g;
		}

		void join(MemUser u, MemGroup g) {
			u.groups.add(g);
			g.members.add(u);
		}

		void addMechanism(AuthenticationMechanism m) {
			mechanisms.put(m.getName(), m);
		}

		void addCredential(MemUser u, String value) {
			credentials.computeIfAbsent(u.getId(), k -> new ArrayList<>()).add(new StoredCredential(TEST_SECRET, value));
		}

		@Override
		public String getId() {
			return "d-" + name;
		}

		@Override
		public String getName() {
			return name;
		}

		@Override
		public Status getStatus() {
			return status;
		}

		@Override
		public Set<String> getAuthenticationMechanisms() {
			return new TreeSet<>(mechanisms.keySet());
		}

		@Override
		public Optional<User> findUser(String userName) throws UserRegistryUnavailableException {
			registry.check();
			MemEntity e = entities.get(userName.toLowerCase(Locale.ROOT) + "|user");
			return e != null && e.getStatus().isActive() ? Optional.of((User) e) : Optional.empty();
		}

		@Override
		public Optional<Group> findGroup(String groupName) throws UserRegistryUnavailableException {
			registry.check();
			MemEntity e = entities.get(groupName.toLowerCase(Locale.ROOT) + "|group");
			return e != null && e.getStatus().isActive() ? Optional.of((Group) e) : Optional.empty();
		}

		@Override
		public List<User> getUsers() throws UserRegistryUnavailableException {
			registry.check();
			List<User> ret = new ArrayList<>();
			for (MemEntity e : entities.values()) {
				if (e instanceof User && e.getStatus().isActive()) {
					ret.add((User) e);
				}
			}
			return ret;
		}

		@Override
		public List<Group> getGroups() throws UserRegistryUnavailableException {
			registry.check();
			List<Group> ret = new ArrayList<>();
			for (MemEntity e : entities.values()) {
				if (e instanceof Group && e.getStatus().isActive()) {
					ret.add((Group) e);
				}
			}
			return ret;
		}

		@Override
		public List<DomainEntity> findByAttribute(String attribute, String value) throws UserRegistryUnavailableException {
			registry.check();
			List<DomainEntity> ret = new ArrayList<>();
			for (MemEntity e : entities.values()) {
				if (e.getStatus().isActive() && value.equals(e.attributes.get(attribute))) {
					ret.add(e);
				}
			}
			return ret;
		}

		@Override
		public Optional<User> findUserByCredential(StoredCredentialType type, String lookupKey)
				throws UserRegistryUnavailableException {
			registry.check();
			for (MemEntity e : entities.values()) {
				if (e instanceof User && e.getStatus().isActive()) {
					for (StoredCredential c : credentials.getOrDefault(e.getId(), new ArrayList<>())) {
						if (c.getType().equals(type) && c.getValue().equals(lookupKey)) {
							return Optional.of((User) e);
						}
					}
				}
			}
			return Optional.empty();
		}

		@Override
		public List<StoredCredential> getCredentials(User user, StoredCredentialType type)
				throws UserRegistryUnavailableException {
			registry.check();
			List<StoredCredential> ret = new ArrayList<>();
			for (StoredCredential c : credentials.getOrDefault(user.getId(), new ArrayList<>())) {
				if (c.getType().equals(type)) {
					ret.add(c);
				}
			}
			return ret;
		}

		@Override
		public Optional<AuthenticationExchange> startAuthentication(String mechanism) {
			AuthenticationMechanism m = mechanisms.get(mechanism.toLowerCase(Locale.ROOT));
			return m == null ? Optional.empty() : Optional.of(m.start(this));
		}
	}

	abstract static class MemEntity implements DomainEntity {
		final MemDomain domain;
		final String id;
		final String name;
		final Status status;
		final Map<String, String> attributes = new LinkedHashMap<>();
		final Set<String> permissions = new LinkedHashSet<>();

		MemEntity(MemDomain domain, String id, String name, Status status) {
			this.domain = domain;
			this.id = id;
			this.name = name;
			this.status = status;
		}

		@Override
		public String getId() {
			return id;
		}

		@Override
		public String getName() {
			return name;
		}

		@Override
		public Domain getDomain() {
			return domain;
		}

		@Override
		public Status getStatus() {
			return status;
		}

		@Override
		public Map<String, String> getAttributes() throws UserRegistryUnavailableException {
			domain.registry.check();
			return new LinkedHashMap<>(attributes);
		}

		@Override
		public Set<String> getPermissions() throws UserRegistryUnavailableException {
			domain.registry.check();
			return new LinkedHashSet<>(permissions);
		}
	}

	static class MemUser extends MemEntity implements User {
		final Set<Group> groups = new LinkedHashSet<>();

		MemUser(MemDomain domain, String id, String name, Status status) {
			super(domain, id, name, status);
		}

		@Override
		public Set<Group> getGroups() throws UserRegistryUnavailableException {
			domain.registry.check();
			return new LinkedHashSet<>(groups);
		}

		@Override
		public Optional<Group> getPrimaryGroup() throws UserRegistryUnavailableException {
			String groupId = getAttributes().get(PRIMARY_GROUP_ATTRIBUTE);
			for (Group g : getGroups()) {
				if (g.getId().equals(groupId)) {
					return Optional.of(g);
				}
			}
			return Optional.empty();
		}
	}

	static class MemGroup extends MemEntity implements Group {
		final Set<User> members = new LinkedHashSet<>();

		MemGroup(MemDomain domain, String id, String name, Status status) {
			super(domain, id, name, status);
		}

		@Override
		public Set<User> getMembers() throws UserRegistryUnavailableException {
			domain.registry.check();
			return new LinkedHashSet<>(members);
		}
	}

	/** One message "name NUL secret"; finishes on the first step. */
	static class OneStepMechanism implements AuthenticationMechanism {
		@Override
		public String getName() {
			return "onestep";
		}

		@Override
		public AuthenticationExchange start(Domain domain) {
			return new BaseExchange(getName()) {
				@Override
				AuthenticationStep run(byte[] message) throws UserRegistryUnavailableException {
					String[] parts = new String(message, StandardCharsets.UTF_8).split("\0", 2);
					return parts.length == 2 ? check(domain, parts[0], parts[1], getName()) : AuthenticationStep.refused("malformed");
				}
			};
		}
	}

	/** First message the name, the server asks for the secret, second message the secret. */
	static class TwoStepMechanism implements AuthenticationMechanism {
		@Override
		public String getName() {
			return "twostep";
		}

		@Override
		public AuthenticationExchange start(Domain domain) {
			return new BaseExchange(getName()) {
				private String userName;

				@Override
				AuthenticationStep run(byte[] message) throws UserRegistryUnavailableException {
					String text = new String(message, StandardCharsets.UTF_8);
					if (userName == null) {
						userName = text;
						return AuthenticationStep.continueWith("secret?".getBytes(StandardCharsets.UTF_8));
					}
					return check(domain, userName, text, getName());
				}
			};
		}
	}

	abstract static class BaseExchange implements AuthenticationExchange {
		private final String mechanism;
		private boolean finished;

		BaseExchange(String mechanism) {
			this.mechanism = mechanism;
		}

		@Override
		public String getMechanism() {
			return mechanism;
		}

		abstract AuthenticationStep run(byte[] message) throws UserRegistryUnavailableException;

		@Override
		public AuthenticationStep step(byte[] clientMessage) {
			if (finished) {
				throw new IllegalStateException("the exchange is finished");
			}
			AuthenticationStep ret;
			try {
				ret = run(clientMessage);
			} catch (UserRegistryUnavailableException e) {
				ret = AuthenticationStep.unavailable(e.getMessage());
			}
			finished = ret.isFinished();
			return ret;
		}

		AuthenticationStep check(Domain domain, String userName, String secret, String method)
				throws UserRegistryUnavailableException {
			Optional<User> user = domain.findUser(userName);
			if (!user.isPresent()) {
				return AuthenticationStep.refused("unknown user");
			}
			for (StoredCredential c : domain.getCredentials(user.get(), TEST_SECRET)) {
				if (c.getValue().equals(secret)) {
					return AuthenticationStep.authenticated(user.get(), method);
				}
			}
			return AuthenticationStep.refused("wrong secret");
		}
	}
}
