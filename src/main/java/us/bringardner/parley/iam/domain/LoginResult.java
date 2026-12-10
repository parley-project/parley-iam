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

import java.util.Objects;

/**
 * How a login ended: one of four outcomes, never an exception. The reason is for the log and is
 * never sent to the client. It is the iam2 form of today's AuthenticationResult, with a
 * {@link User} in place of a principal (iam2 decisions 17 and 59).
 */
public final class LoginResult {

	/** The four outcomes. */
	public enum Outcome {
		/** The credential is good; the result carries the user and the method used. */
		AUTHENTICATED,
		/** The credential is wrong, or the user is unknown. */
		REFUSED,
		/** This domain doesn't handle this kind of credential. */
		UNSUPPORTED,
		/** The store can't answer now (its database is down); this is not counted as a failed login. */
		UNAVAILABLE
	}

	private final Outcome outcome;
	private final User user;
	private final String method;
	private final String reason;

	private LoginResult(Outcome outcome, User user, String method, String reason) {
		this.outcome = outcome;
		this.user = user;
		this.method = method;
		this.reason = reason;
	}

	/**
	 * @param user who logged in
	 * @param method how, for example "password", "scram-sha-256" or "publickey"
	 * @return a result for a good login
	 */
	public static LoginResult authenticated(User user, String method) {
		Objects.requireNonNull(user, "user");
		Objects.requireNonNull(method, "method");
		return new LoginResult(Outcome.AUTHENTICATED, user, method, "authenticated");
	}

	/**
	 * @param reason why, for the log only
	 * @return a result for a wrong credential or an unknown user
	 */
	public static LoginResult refused(String reason) {
		return new LoginResult(Outcome.REFUSED, null, null, reason);
	}

	/**
	 * @param reason why, for the log only
	 * @return a result for a kind of credential this domain does not handle
	 */
	public static LoginResult unsupported(String reason) {
		return new LoginResult(Outcome.UNSUPPORTED, null, null, reason);
	}

	/**
	 * @param reason why, for the log only
	 * @return a result for a store that can't answer now
	 */
	public static LoginResult unavailable(String reason) {
		return new LoginResult(Outcome.UNAVAILABLE, null, null, reason);
	}

	/** @return how the login ended */
	public Outcome getOutcome() {
		return outcome;
	}

	/** @return true for a good login */
	public boolean isAuthenticated() {
		return outcome == Outcome.AUTHENTICATED;
	}

	/** @return the user for AUTHENTICATED, otherwise null */
	public User getUser() {
		return user;
	}

	/** @return how the user logged in for AUTHENTICATED, otherwise null */
	public String getMethod() {
		return method;
	}

	/** @return why, for the log; never send it to the client */
	public String getReason() {
		return reason;
	}

	@Override
	public String toString() {
		return outcome + (user == null ? "" : " " + user.getName() + " by " + method) + " (" + reason + ")";
	}
}
