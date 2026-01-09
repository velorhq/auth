package logger

import (
	"log"
	"os"
)

var (
	infoLogger  *log.Logger
	errorLogger *log.Logger
)

func Init(environment string) {
	infoLogger = log.New(os.Stdout, "INFO: ", log.Ldate|log.Ltime|log.Lshortfile)
	errorLogger = log.New(os.Stderr, "ERROR: ", log.Ldate|log.Ltime|log.Lshortfile)
}

func Info(msg string, args ...interface{}) {
	if len(args) > 0 {
		infoLogger.Printf(msg+" %v", args...)
	} else {
		infoLogger.Println(msg)
	}
}

func Error(msg string, args ...interface{}) {
	if len(args) > 0 {
		errorLogger.Printf(msg+" %v", args...)
	} else {
		errorLogger.Println(msg)
	}
}

func Fatal(msg string, args ...interface{}) {
	if len(args) > 0 {
		errorLogger.Fatalf(msg+" %v", args...)
	} else {
		errorLogger.Fatalln(msg)
	}
}
