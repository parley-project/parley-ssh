/**
 * <PRE>
 * 
 * Copyright Tony Bringardner 1998, 2026 <A href="http://bringardner.com/tony">Tony Bringardner</A>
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
 * ~version~V000.00.01-V000.00.00-
 */
package us.bringardner.parley.ssh.server;

import java.io.IOException;
import java.util.ArrayDeque;
import java.util.Deque;

import us.bringardner.parley.files.FileSource;
import us.bringardner.parley.files.fileproxy.FileProxyFactory;
import us.bringardner.parley.iam.ParleyPrincipal;
import us.bringardner.parley.ssh.SshFiles;
import us.bringardner.parley.ssh.sftp.server.SftpSubsystemFactory;

/**
 * SFTP for {@link ServiceSetup}: each user's root folder.
 *
 * @author Tony Bringardner
 */
final class SftpSetup {

	/** The principal's attribute for a user's root folder: the same one FTP uses */
	static final String PARAMETER_USER_ROOT = "userRoot";
	private SftpSetup() {
	}

	/**
	 * Each user's root is the principal's userRoot attribute, as for FTP; a user without one gets no
	 * SFTP. With a DataStore it is a folder inside it ({@code /} is all of it), made if missing.
	 */
	static void add(SshServer server) {
		server.addSubsystem(new SftpSubsystemFactory(env -> {
			FileSource dir = rootOf(env.getPrincipal(), server.getDataStore());
			if( dir == null || !dir.isDirectory() ) {
				server.logInfo("No SFTP for "+env.getUser()+": "+(dir == null ? "no folder" : "not a folder: "+dir));
				return null;
			}
			if( dir.getFileSourceFactory() instanceof FileProxyFactory ) {
				return new FileProxyFactory().createFileSource(dir.getCanonicalPath());
			}
			return dir;
		}));
	}

	/**
	 * The folder of a user, or null for none. Without a DataStore the attribute is a path on this
	 * machine, and {@code /} (all of a DataStore) is then none, not all of the machine.
	 */
	static FileSource rootOf(ParleyPrincipal principal, FileSource dataStore) throws IOException {
		Object root = principal == null ? null : principal.getAttribute(PARAMETER_USER_ROOT);
		if( root == null || root.toString().trim().isEmpty() ) {
			return null;
		}
		String path = root.toString().trim();
		if( dataStore == null ) {
			return path.equals("/") ? null : SshFiles.local(path);
		}
		// ".." never leaves the DataStore
		Deque<String> names = new ArrayDeque<>();
		for(String name : path.replace('\\', '/').split("/")) {
			if( name.equals("..") ) {
				names.pollLast();
			} else if( !name.isEmpty() && !name.equals(".") ) {
				names.add(name);
			}
		}
		FileSource dir = dataStore;
		for(String name : names) {
			dir = dir.getChild(name);
		}
		if( !dir.exists() && !dir.mkdirs() ) {
			return null;
		}
		return dir;
	}

}
