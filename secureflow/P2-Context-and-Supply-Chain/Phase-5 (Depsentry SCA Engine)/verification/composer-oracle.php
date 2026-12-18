<?php
spl_autoload_register(function ($class) {
    $prefix = "Composer\\Semver\\";
    if (str_starts_with($class, $prefix)) {
        require "/refs/composer/src/" . str_replace("\\", "/", substr($class, strlen($prefix))) . ".php";
    }
});
$parser = new Composer\Semver\VersionParser();
while (($line = fgets(STDIN)) !== false) {
    [$lhs, $rhs] = explode("\t", rtrim($line, "\r\n"), 2);
    try {
        $left = $parser->normalize($lhs);
        $right = $parser->normalize($rhs);
        $cmp = Composer\Semver\Comparator::greaterThan($left, $right) ? 1 :
            (Composer\Semver\Comparator::lessThan($left, $right) ? -1 : 0);
        echo $cmp, PHP_EOL;
    } catch (UnexpectedValueException $exception) {
        echo "unsupported", PHP_EOL;
    }
}

