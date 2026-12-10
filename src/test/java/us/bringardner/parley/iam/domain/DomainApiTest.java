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

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.util.Optional;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import us.bringardner.parley.iam.Requester;
import us.bringardner.parley.iam.StoredCredentialType;
import us.bringardner.parley.iam.UserRegistryUnavailableException;
import us.bringardner.parley.iam.credential.CertificateCredential;
import us.bringardner.parley.iam.credential.PasswordCredential;
import us.bringardner.parley.iam.credential.ProofCredential;
import us.bringardner.parley.iam.domain.LoginResult.Outcome;
import us.bringardner.parley.iam.domain.MemoryDomainRegistry.MemDomain;
import us.bringardner.parley.iam.domain.MemoryDomainRegistry.MemGroup;
import us.bringardner.parley.iam.domain.MemoryDomainRegistry.MemUser;

/** Tries the iam2 interfaces against the small in-memory registry. */
class DomainApiTest {

	private MemoryDomainRegistry registry;
	private MemDomain domain;
	private MemUser alice;
	private MemGroup staff;

	@BeforeEach
	void setUp() {
		registry = new MemoryDomainRegistry();
		domain = registry.addDomain("example.com", MemoryDomainRegistry.ACTIVE);
		domain.addMechanism("plain");
		domain.addMechanism("scram-sha-256");
		alice = domain.addUser("Alice", MemoryDomainRegistry.ACTIVE);
		staff = domain.addGroup("staff");
		domain.join(alice, staff);
		domain.addCredential(alice, "s3cret");
	}

	private static final Requester REQUESTER = Requester.withoutAddress("test");

	private static PasswordCredential password(String user, String secret) {
		return new PasswordCredential(user, secret.toCharArray(), REQUESTER);
	}

	@Test
	void statusActiveIsTheOnlyOneThatAllowsLogin() {
		assertTrue(MemoryDomainRegistry.ACTIVE.isActive());
		assertFalse(MemoryDomainRegistry.INACTIVE.isActive());
		assertFalse(new Status(3, "deleted", null).isActive());
		assertTrue(new Status(9, "ACTIVE", null).isActive());
	}

	@Test
	void registryFindsActiveDomainsOnly() throws Exception {
		registry.addDomain("old.example", MemoryDomainRegistry.INACTIVE);
		assertEquals(1, registry.getDomains().size());
		assertTrue(registry.findDomain("EXAMPLE.com").isPresent());
		assertFalse(registry.findDomain("old.example").isPresent());
	}

	@Test
	void namesAreFoundWithoutRegardToCaseAndKeepTheirCase() throws Exception {
		Optional<User> found = domain.findUser("aLiCe");
		assertTrue(found.isPresent());
		assertEquals("Alice", found.get().getName());
		assertEquals("example.com", found.get().getDomain().getName());
		assertTrue(domain.findGroup("STAFF").isPresent());
	}

	@Test
	void inactiveRecordsAreNotFound() throws Exception {
		domain.addUser("bob", MemoryDomainRegistry.INACTIVE);
		assertFalse(domain.findUser("bob").isPresent());
		assertEquals(1, domain.getUsers().size());
	}

	@Test
	void aUserKnowsItsGroupsAndAGroupKnowsItsMembers() throws Exception {
		assertEquals(1, alice.getGroups().size());
		assertTrue(staff.getMembers().contains(alice));
	}

	@Test
	void permissionsCountFromTheUserAndFromItsGroups() throws Exception {
		assertFalse(alice.isPermitted("shell"));
		staff.permissions.add("shell");
		assertTrue(alice.isPermitted("SHELL"));
		alice.permissions.add("ADMIN");
		assertTrue(alice.isPermitted("admin"));
		assertFalse(alice.isPermitted("forward"));
	}

	@Test
	void primaryGroupIsAnAttributeHoldingTheGroupId() throws Exception {
		assertFalse(alice.getPrimaryGroup().isPresent());
		alice.attributes.put(User.PRIMARY_GROUP_ATTRIBUTE, staff.getId());
		assertEquals(staff, alice.getPrimaryGroup().get());
		assertEquals(staff.getId(), alice.getAttributes().get("primary_group"));
	}

	@Test
	void findByAttributeAnswersForUsersAndGroups() throws Exception {
		alice.attributes.put("uid", "1000");
		staff.attributes.put("gid", "1000");
		assertEquals(1, domain.findByAttribute("uid", "1000").size());
		assertEquals(alice, domain.findByAttribute("uid", "1000").get(0));
		assertEquals(staff, domain.findByAttribute("gid", "1000").get(0));
		assertTrue(domain.findByAttribute("uid", "2000").isEmpty());
		assertTrue(domain.findByAttribute("nothing", "x").isEmpty());
	}

	@Test
	void entityIdsDiffer() {
		assertNotEquals(alice.getId(), staff.getId());
	}

	@Test
	void aGoodPasswordAuthenticatesTheUser() {
		LoginResult result = domain.authenticate(password("ALICE", "s3cret"));
		assertEquals(Outcome.AUTHENTICATED, result.getOutcome());
		assertTrue(result.isAuthenticated());
		assertEquals(alice, result.getUser());
		assertEquals("password", result.getMethod());
	}

	@Test
	void aWrongPasswordAndAnUnknownUserAreRefused() {
		assertEquals(Outcome.REFUSED, domain.authenticate(password("alice", "nope")).getOutcome());
		assertEquals(Outcome.REFUSED, domain.authenticate(password("zed", "s3cret")).getOutcome());
		assertNull(domain.authenticate(password("alice", "nope")).getUser());
	}

	@Test
	void anInactiveUserCannotLogIn() {
		MemUser bob = domain.addUser("bob", MemoryDomainRegistry.INACTIVE);
		domain.addCredential(bob, "pw");
		assertEquals(Outcome.REFUSED, domain.authenticate(password("bob", "pw")).getOutcome());
	}

	@Test
	void theProtocolRunsItsOwnExchangeAndTheDomainHandsItTheStoredSecret() {
		ProofCredential good = new ProofCredential("alice", MemoryDomainRegistry.TEST_SECRET,
				stored -> "s3cret".equals(stored.getValue()), REQUESTER);
		LoginResult result = domain.authenticate(good);
		assertEquals(Outcome.AUTHENTICATED, result.getOutcome());
		assertEquals(alice, result.getUser());
		ProofCredential bad = new ProofCredential("alice", MemoryDomainRegistry.TEST_SECRET,
				stored -> false, REQUESTER);
		assertEquals(Outcome.REFUSED, domain.authenticate(bad).getOutcome());
	}

	@Test
	void aProofCheckThatFailsToTalkToTheClientRefusesTheLogin() {
		ProofCredential broken = new ProofCredential("alice", MemoryDomainRegistry.TEST_SECRET, stored -> {
			throw new IOException("client went away");
		}, REQUESTER);
		assertEquals(Outcome.REFUSED, domain.authenticate(broken).getOutcome());
	}

	@Test
	void aKindOfCredentialTheDomainDoesNotCheckIsUnsupported() {
		assertTrue(domain.supports(PasswordCredential.class, null));
		assertTrue(domain.supports(ProofCredential.class, MemoryDomainRegistry.TEST_SECRET));
		assertFalse(domain.supports(ProofCredential.class, new StoredCredentialType("tsig-secret")));
		assertFalse(domain.supports(CertificateCredential.class, null));
	}

	@Test
	void anUnreachableStoreIsUnavailableNotRefused() {
		registry.down = true;
		assertEquals(Outcome.UNAVAILABLE, domain.authenticate(password("alice", "s3cret")).getOutcome());
		assertThrows(UserRegistryUnavailableException.class, () -> registry.getDomains());
		assertThrows(UserRegistryUnavailableException.class, () -> domain.findUser("alice"));
	}

	@Test
	void theDomainListsItsMechanismsAsData() {
		assertEquals("[plain, scram-sha-256]", domain.getAuthenticationMechanisms().toString());
	}
}
