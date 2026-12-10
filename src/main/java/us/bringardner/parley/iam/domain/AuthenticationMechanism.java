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

/**
 * A way of proving who you are, plugged into a domain: plain password over TLS, SCRAM-SHA-256,
 * public key, client certificate or bearer token (iam2 decision 15). A domain lists the
 * mechanism names it allows and starts an exchange of the one the client chooses. The
 * mechanism reads what it needs (stored credentials) from the domain and checks its own stored
 * format; the registry needs no schema change to add one.
 */
public interface AuthenticationMechanism {

	/** @return the name clients use, for example "plain" or "scram-sha-256" (lower case) */
	String getName();

	/**
	 * @param domain the domain whose users log in
	 * @return a new exchange for one login
	 */
	AuthenticationExchange start(Domain domain);
}
