import java.io.BufferedReader;
import java.io.InputStreamReader;
import org.apache.maven.artifact.versioning.ComparableVersion;

class MavenOracle {
    public static void main(String[] args) throws Exception {
        try (var reader = new BufferedReader(new InputStreamReader(System.in))) {
            for (String line; (line = reader.readLine()) != null;) {
                var pair = line.split("\t", -1);
                System.out.println(Integer.signum(new ComparableVersion(pair[0])
                    .compareTo(new ComparableVersion(pair[1]))));
            }
        }
    }
}

