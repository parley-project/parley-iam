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
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.charset.StandardCharsets;
import java.util.Optional;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import us.bringardner.parley.iam.UserRegistryUnavailableException;
import us.bringardner.parley.iam.domain.AuthenticationStep.Outcome;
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
		domain.addMechanism(new MemoryDomainRegistry.OneStepMechanism());
		domain.addMechanism(new MemoryDomainRegistry.TwoStepMechanism());
		alice = domain.addUser("Alice", MemoryDomainRegistry.ACTIVE);
		staff = domain.addGroup("staff");
		domain.join(alice, staff);
		domain.addCredential(alice, "s3cret");
	}

	private static byte[] bytes(String s) {
		return s.getBytes(StandardCharsets.UTF_8);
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
	void aOneStepMechanismFinishesOnTheFirstCall() {
		AuthenticationExchange ex = domain.startAuthentication("ONESTEP").get();
		AuthenticationStep step = ex.step(bytes("alice\0s3cret"));
		assertEquals(Outcome.AUTHENTICATED, step.getOutcome());
		assertTrue(step.isFinished());
		assertEquals(alice, step.getUser());
		assertEquals("onestep", step.getMethod());
	}

	@Test
	void aWrongSecretAndAnUnknownUserAreRefused() {
		assertEquals(Outcome.REFUSED, domain.startAuthentication("onestep").get().step(bytes("alice\0nope")).getOutcome());
		assertEquals(Outcome.REFUSED, domain.startAuthentication("onestep").get().step(bytes("zed\0s3cret")).getOutcome());
	}

	@Test
	void aTwoStepMechanismAsksForMoreFirst() {
		AuthenticationExchange ex = domain.startAuthentication("twostep").get();
		AuthenticationStep first = ex.step(bytes("alice"));
		assertEquals(Outcome.CONTINUE, first.getOutcome());
		assertFalse(first.isFinished());
		assertEquals("secret?", new String(first.getServerMessage(), StandardCharsets.UTF_8));
		AuthenticationStep second = ex.step(bytes("s3cret"));
		assertEquals(Outcome.AUTHENTICATED, second.getOutcome());
		assertEquals(alice, second.getUser());
	}

	@Test
	void aMechanismTheDomainDoesNotAllowGivesNoExchange() {
		assertFalse(domain.startAuthentication("cram-md5").isPresent());
		assertEquals("[onestep, twostep]", domain.getAuthenticationMechanisms().toString());
	}

	@Test
	void aFinishedExchangeCannotBeUsedAgain() {
		AuthenticationExchange ex = domain.startAuthentication("onestep").get();
		ex.step(bytes("alice\0s3cret"));
		assertThrows(IllegalStateException.class, () -> ex.step(bytes("alice\0s3cret")));
	}

	@Test
	void anUnreachableStoreIsUnavailableNotRefused() {
		AuthenticationExchange ex = domain.startAuthentication("onestep").get();
		registry.down = true;
		AuthenticationStep step = ex.step(bytes("alice\0s3cret"));
		assertEquals(Outcome.UNAVAILABLE, step.getOutcome());
		assertThrows(UserRegistryUnavailableException.class, () -> registry.getDomains());
		assertThrows(UserRegistryUnavailableException.class, () -> domain.findUser("alice"));
	}

	@Test
	void aStepKeepsItsOwnCopyOfTheServerMessage() {
		byte[] message = bytes("abc");
		AuthenticationStep step = AuthenticationStep.continueWith(message);
		message[0] = 'x';
		assertEquals("abc", new String(step.getServerMessage(), StandardCharsets.UTF_8));
		step.getServerMessage()[0] = 'y';
		assertEquals("abc", new String(step.getServerMessage(), StandardCharsets.UTF_8));
		assertEquals(0, AuthenticationStep.refused("no").getServerMessage().length);
	}
}
