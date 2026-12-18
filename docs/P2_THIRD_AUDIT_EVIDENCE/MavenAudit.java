import java.io.*;
import org.apache.maven.artifact.versioning.ComparableVersion;
class MavenAudit {
    public static void main(String[] args) throws Exception {
        try (var input = new BufferedReader(new InputStreamReader(System.in))) {
            for (String line; (line = input.readLine()) != null;) {
                var pair = line.split("\t");
                var left = new ComparableVersion(pair[0]);
                var right = new ComparableVersion(pair[1]);
                System.out.println(Integer.signum(left.compareTo(right)));
            }
        }
    }
}
