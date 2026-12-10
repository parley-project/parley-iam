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

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotSame;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import org.junit.jupiter.api.Test;

import us.bringardner.parley.iam.domain.DomainChanges.Action;
import us.bringardner.parley.iam.domain.DomainChanges.Step;

class DomainChangesTest {

	@Test
	void stepsKeepTheirOrderAndWhatTheyNeed() {
		DomainChanges changes = new DomainChanges().createUser("tony").setAttribute("tony", "maildrop", "x/tony")
				.createGroup("sales").addMember("sales", "tony").grant("tony", "shell").revoke("sales", "exec")
				.setEnabled("tony", false).removePassword("tony").delete("sales");
		assertEquals(9, changes.getSteps().size());
		Step attr = changes.getSteps().get(1);
		assertEquals(Action.SET_ATTRIBUTE, attr.getAction());
		assertEquals("tony", attr.getName());
		assertEquals("maildrop", attr.getAttribute());
		assertEquals("x/tony", attr.getValue());
		Step member = changes.getSteps().get(3);
		assertEquals("sales", member.getName());
		assertEquals("tony", member.getMember());
		assertNull(member.getAttribute());
		assertEquals("shell", changes.getSteps().get(4).getPermission());
		assertEquals("exec", changes.getSteps().get(5).getPermission());
		assertTrue(!changes.getSteps().get(6).isEnabled());
		assertTrue(!changes.isEmpty());
		assertTrue(new DomainChanges().isEmpty());
	}

	@Test
	void aNullValueRemovesAnAttribute() {
		Step s = new DomainChanges().setAttribute("tony", "uid", null).getSteps().get(0);
		assertNull(s.getValue());
	}

	@Test
	void passwordIsCopiedAndWipedByClear() {
		char[] pw = "secret".toCharArray();
		DomainChanges changes = new DomainChanges().setPassword("tony", pw);
		char[] held = changes.getSteps().get(0).getPassword();
		assertNotSame(pw, held);
		assertArrayEquals("secret".toCharArray(), held);
		changes.clear();
		assertArrayEquals(new char[6], held);
		assertArrayEquals("secret".toCharArray(), pw);
	}

	@Test
	void stepsThatCantWorkAreRefusedWhenAdded() {
		assertThrows(IllegalArgumentException.class, () -> new DomainChanges().createUser(null));
		assertThrows(IllegalArgumentException.class, () -> new DomainChanges().createGroup(""));
		assertThrows(IllegalArgumentException.class, () -> new DomainChanges().setAttribute("a", "", "v"));
		assertThrows(IllegalArgumentException.class, () -> new DomainChanges().addMember("g", null));
		assertThrows(IllegalArgumentException.class, () -> new DomainChanges().grant("a", ""));
		assertThrows(IllegalArgumentException.class, () -> new DomainChanges().setPassword("a", new char[0]));
	}
}
