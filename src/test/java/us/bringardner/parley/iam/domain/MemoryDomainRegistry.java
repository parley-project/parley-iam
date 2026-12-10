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

import java.io.IOException;
import java.util.Arrays;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.TreeSet;

import us.bringardner.parley.iam.Credential;
import us.bringardner.parley.iam.StoredCredential;
import us.bringardner.parley.iam.StoredCredentialType;
import us.bringardner.parley.iam.UserRegistryUnavailableException;
import us.bringardner.parley.iam.credential.PasswordCredential;
import us.bringardner.parley.iam.credential.ProofCredential;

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
		final Set<String> mechanisms = new TreeSet<>();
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

		void addMechanism(String mechanism) {
			mechanisms.add(mechanism);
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
			return new TreeSet<>(mechanisms);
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
		public void apply(DomainChanges changes) throws UserRegistryUnavailableException {
			registry.check();
			throw new UnsupportedOperationException("this test domain is for reading only; the JDBC registry carries out changes");
		}

		@Override
		public boolean supports(Class<? extends Credential> kind, StoredCredentialType stored) {
			return kind == PasswordCredential.class || (kind == ProofCredential.class && TEST_SECRET.equals(stored));
		}

		@Override
		public LoginResult authenticate(Credential credential) {
			try {
				registry.check();
				if (credential.getUser() == null) {
					return LoginResult.unsupported("this test domain needs a user name");
				}
				Optional<User> user = findUser(credential.getUser());
				if (!user.isPresent()) {
					return LoginResult.refused("unknown user");
				}
				if (credential instanceof PasswordCredential) {
					char[] password = ((PasswordCredential) credential).getPassword();
					try {
						for (StoredCredential c : stored(user.get(), TEST_SECRET)) {
							if (c.getValue().equals(new String(password))) {
								return LoginResult.authenticated(user.get(), "password");
							}
						}
					} finally {
						Arrays.fill(password, '\0');
					}
					return LoginResult.refused("wrong password");
				}
				if (credential instanceof ProofCredential) {
					ProofCredential proof = (ProofCredential) credential;
					for (StoredCredential c : stored(user.get(), proof.getStoredType())) {
						if (proof.getVerifier().verify(c)) {
							return LoginResult.authenticated(user.get(), "proof");
						}
					}
					return LoginResult.refused("the proof was not accepted");
				}
				return LoginResult.unsupported("not a credential this test domain checks");
			} catch (UserRegistryUnavailableException e) {
				return LoginResult.unavailable(e.getMessage());
			} catch (IOException e) {
				return LoginResult.refused("the exchange with the client failed: " + e.getMessage());
			}
		}

		private List<StoredCredential> stored(User user, StoredCredentialType type) {
			List<StoredCredential> ret = new ArrayList<>();
			for (StoredCredential c : credentials.getOrDefault(user.getId(), new ArrayList<>())) {
				if (c.getType().equals(type)) {
					ret.add(c);
				}
			}
			return ret;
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
}
