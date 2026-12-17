def call(Closure body) {
    def attempts = 0
    def delays = [1, 2]
    while (true) {
        try {
            attempts++
            return body()
        } catch (Exception e) {
            if (attempts > delays.size()) {
                throw e
            }
            sleep time: delays[attempts - 1], unit: 'SECONDS'
        }
    }
}
