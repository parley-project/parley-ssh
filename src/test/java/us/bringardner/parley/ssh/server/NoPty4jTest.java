package us.bringardner.parley.ssh.server;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.io.File;
import java.net.MalformedURLException;
import java.net.URL;
import java.net.URLClassLoader;
import java.util.ArrayList;
import java.util.List;

import org.junit.jupiter.api.Test;

/** pty4j is optional: everything must load without it. */
public class NoPty4jTest {

	/** @return the class path without pty4j */
	private static URL[] classPathWithoutPty4j() throws MalformedURLException {
		List<URL> ret = new ArrayList<>();
		for (String property : new String[] { "java.class.path", "jdk.module.path" }) {
			for (String entry : System.getProperty(property, "").split(File.pathSeparator)) {
				if (!entry.isEmpty() && !new File(entry).getName().startsWith("pty4j")) {
					ret.add(new File(entry).toURI().toURL());
				}
			}
		}
		return ret.toArray(new URL[0]);
	}

	@Test
	public void aShellCommandCanBeSetUpWithoutPty4j() throws Exception {
		// a loader of its own, so pty4j really is missing for the classes under test
		try (URLClassLoader loader = new URLClassLoader(classPathWithoutPty4j(), ClassLoader.getPlatformClassLoader())) {
			assertThrows(ClassNotFoundException.class, () -> loader.loadClass("com.pty4j.PtyProcess"));

			Class<?> factory = loader.loadClass(ProcessShellFactory.class.getName());
			factory.getConstructor(File.class, List.class).newInstance(null, List.of("/bin/sh"));
			assertEquals(Boolean.FALSE, factory.getMethod("isPtySupported").invoke(null));
		}
	}
}
