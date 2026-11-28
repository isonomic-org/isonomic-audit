var rootCmd = &cobra.Command{
cmd := &cobra.Command{Use: "deploy"}
	Run: func(cmd *cobra.Command, args []string) {
	RunE: func(cmd *cobra.Command, args []string) error {
	PreRun: func(cmd *cobra.Command, args []string) {
	PostRun: func(cmd *cobra.Command, args []string) {
rootCmd.PersistentFlags().StringVar(&cfgFile, "config", "", "config file")
rootCmd.PersistentFlags().BoolVar(&verbose, "verbose", false, "verbose output")
rootCmd.PersistentFlags().IntVar(&port, "port", 8080, "port number")
rootCmd.AddCommand(deployCmd)